//! OpenTelemetry: Forge's metrics, traces and logs, exported over OTLP.
//!
//! * [`Telemetry`] sets up the OpenTelemetry SDK for the signals
//!   `[telemetry]` turns on, each with its OTLP/HTTP exporter, configured
//!   by the standard `OTEL_*` variables (`OTEL_EXPORTER_OTLP_ENDPOINT`,
//!   `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_SERVICE_NAME`,
//!   `OTEL_RESOURCE_ATTRIBUTES`, `OTEL_TRACES_SAMPLER`, …): Forge's
//!   instruments ([`forge_telemetry`]) record on its meter provider, the
//!   `tracing` spans of [`forge_telemetry::TARGET`] become trace spans, and
//!   the `tracing` events become log records, which carry the trace and
//!   span they happened in.
//! * [`track`], the middleware of the main listener: the HTTP server span of
//!   every request (joining the caller's trace from its `traceparent`) and
//!   the HTTP metrics: request duration by surface (from the route, never
//!   the raw path), method and status, the requests in flight and the
//!   response body sizes. It also counts the request in the traffic
//!   statistics ([`crate::traffic`]) by day, repository and client address,
//!   which the metrics' bounded attributes leave out.
//! * [`install_live_source`]: what the SDK reads from the process when it
//!   collects (the connection pool, the blob cache's counters, those of `GET
//!   /admin/blob-cache`, the circuit breaker, the staging space, the
//!   backplane).
//! * The **inventory worker** ([`spawn_inventory`]): repositories by format
//!   and kind, each repository's versions and stored bytes, and the outbox
//!   backlog, counted every `telemetry.inventory_interval_seconds`, never
//!   per collection.
//! * [`AcquireTimes`], the tracing layer that turns the connection pool's
//!   acquire events into `db.client.connection.wait_time`, installed only
//!   with the metrics on ([`acquire_times`]).

use std::borrow::Cow;
use std::collections::HashSet;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use axum::body::{Body, Bytes};
use axum::extract::{MatchedPath, Request, State};
use axum::http::{header, HeaderMap};
use axum::middleware::Next;
use axum::response::Response;
use forge_db::model::RepoKind;
use forge_telemetry::http::Surface;
use forge_telemetry::{inventory, live, storage};
use forge_traffic::Recorder;
use http_body::{Frame, SizeHint};
use opentelemetry::metrics::MeterProvider as _;
use opentelemetry::propagation::Extractor;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry::KeyValue;
use opentelemetry_otlp::WithHttpConfig as _;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::logs::SdkLoggerProvider;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::exporter::PushMetricExporter;
use opentelemetry_sdk::metrics::{self as sdk_metrics, SdkMeterProvider, Stream, Temporality};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::resource::{EnvResourceDetector, TelemetryResourceDetector};
use opentelemetry_sdk::trace::SdkTracerProvider;
use opentelemetry_sdk::Resource;
use tokio::task::JoinHandle;
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;
use tracing_subscriber::filter::{filter_fn, FilterExt};
use tracing_subscriber::layer::{Filter, Layer};
use tracing_subscriber::{EnvFilter, Registry};

use crate::config::TelemetryConfig;
use crate::state::AppState;
use crate::web_ui::is_under;

/// A layer of the process's `tracing` subscriber.
pub type BoxedLayer = Box<dyn Layer<Registry> + Send + Sync>;

/// The OpenTelemetry providers of the signals `[telemetry]` turns on.
#[derive(Default)]
pub struct Telemetry {
    meter: Option<SdkMeterProvider>,
    tracer: Option<SdkTracerProvider>,
    logger: Option<SdkLoggerProvider>,
}

impl Telemetry {
    /// The providers of the signals `config` turns on, each exporting over
    /// OTLP/HTTP to where the `OTEL_EXPORTER_OTLP_*` variables say (by
    /// default `http://localhost:4318`). Nothing when none is on, or with
    /// `OTEL_SDK_DISABLED=true`.
    pub fn new(config: &TelemetryConfig) -> anyhow::Result<Telemetry> {
        if !config.any() || env_flag("OTEL_SDK_DISABLED") {
            return Ok(Telemetry::default());
        }
        refuse_grpc()?;
        let resource = resource();
        let meter = if config.metrics {
            let exporter = opentelemetry_otlp::MetricExporter::builder()
                .with_http()
                .with_http_client(direct_client(
                    opentelemetry_otlp::OTEL_EXPORTER_OTLP_METRICS_TIMEOUT,
                )?)
                .build()
                .context("build the OTLP metric exporter")?;
            Some(meter_provider(
                config.per_repository,
                resource.clone(),
                exporter,
            ))
        } else {
            None
        };
        let tracer = if config.traces {
            let exporter = opentelemetry_otlp::SpanExporter::builder()
                .with_http()
                .with_http_client(direct_client(
                    opentelemetry_otlp::OTEL_EXPORTER_OTLP_TRACES_TIMEOUT,
                )?)
                .build()
                .context("build the OTLP span exporter")?;
            Some(
                SdkTracerProvider::builder()
                    .with_resource(resource.clone())
                    .with_batch_exporter(exporter)
                    .build(),
            )
        } else {
            None
        };
        let logger = if config.logs {
            let exporter = opentelemetry_otlp::LogExporter::builder()
                .with_http()
                .with_http_client(direct_client(
                    opentelemetry_otlp::OTEL_EXPORTER_OTLP_LOGS_TIMEOUT,
                )?)
                .build()
                .context("build the OTLP log exporter")?;
            Some(
                SdkLoggerProvider::builder()
                    .with_resource(resource)
                    .with_batch_exporter(exporter)
                    .build(),
            )
        } else {
            None
        };
        Ok(Telemetry {
            meter,
            tracer,
            logger,
        })
    }

    /// Providers built by the caller (tests: in-memory exporters).
    pub fn from_providers(
        meter: Option<SdkMeterProvider>,
        tracer: Option<SdkTracerProvider>,
        logger: Option<SdkLoggerProvider>,
    ) -> Telemetry {
        Telemetry {
            meter,
            tracer,
            logger,
        }
    }

    /// Whether metrics are exported.
    pub fn metrics(&self) -> bool {
        self.meter.is_some()
    }

    /// Make the providers the process's: Forge's instruments record on the
    /// meter provider, and incoming requests are read for a W3C
    /// `traceparent` to join.
    pub fn install(&self) {
        if let Some(meter) = &self.meter {
            opentelemetry::global::set_meter_provider(meter.clone());
            forge_telemetry::init(&meter.meter("forge"));
        }
        if let Some(tracer) = &self.tracer {
            opentelemetry::global::set_tracer_provider(tracer.clone());
            opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());
        }
    }

    /// The `tracing` layers that export: the spans of
    /// [`forge_telemetry::TARGET`] as trace spans, and the events the log
    /// prints (`RUST_LOG`) as log records. Never the SDK's and the HTTP
    /// client's own events, which would feed back into the export.
    pub fn layers(&self) -> Vec<BoxedLayer> {
        let mut layers: Vec<BoxedLayer> = Vec::new();
        if let Some(tracer) = &self.tracer {
            layers.push(Box::new(
                WithoutProbes(
                    tracing_opentelemetry::layer()
                        .with_tracer(tracer.tracer("forge"))
                        .with_tracked_inactivity(false)
                        .with_location(false)
                        .with_threads(false)
                        .with_target(false),
                )
                .with_filter(
                    tracing_subscriber::filter::Targets::new()
                        .with_target(forge_telemetry::TARGET, tracing::Level::INFO),
                ),
            ));
        }
        if let Some(logger) = &self.logger {
            layers.push(Box::new(
                opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge::new(logger)
                    .with_filter(export_log_filter()),
            ));
        }
        layers
    }

    /// Export what is buffered and stop. Blocks: call it off the async
    /// workers.
    pub fn shutdown(&self) {
        if let Some(tracer) = &self.tracer {
            if let Err(e) = tracer.shutdown() {
                tracing::warn!(error = %e, "flushing the trace export failed");
            }
        }
        if let Some(meter) = &self.meter {
            if let Err(e) = meter.shutdown() {
                tracing::warn!(error = %e, "flushing the metric export failed");
            }
        }
        if let Some(logger) = &self.logger {
            if let Err(e) = logger.shutdown() {
                tracing::warn!(error = %e, "flushing the log export failed");
            }
        }
    }
}

/// The HTTP client of one signal's exporter. It connects to the endpoint
/// itself, whatever `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and the
/// platform's proxy settings say: those are for the upstream traffic of proxy
/// repositories, while the OTLP endpoint is the operator's own Collector,
/// beside Forge. The exporter's default client would send the exports, and
/// `OTEL_EXPORTER_OTLP_HEADERS` with them, to the outbound proxy (#558).
///
/// The timeout is the one the exporter gives its default client:
/// `signal_timeout_var`, then `OTEL_EXPORTER_OTLP_TIMEOUT`, in milliseconds.
fn direct_client(signal_timeout_var: &str) -> anyhow::Result<reqwest::blocking::Client> {
    let timeout = [
        signal_timeout_var,
        opentelemetry_otlp::OTEL_EXPORTER_OTLP_TIMEOUT,
    ]
    .iter()
    .find_map(|var| std::env::var(var).ok()?.parse().ok())
    .map_or(
        opentelemetry_otlp::OTEL_EXPORTER_OTLP_TIMEOUT_DEFAULT,
        Duration::from_millis,
    );
    // A blocking client starts a runtime of its own, which panics on an
    // async worker: build it on a thread, like the exporter builds its own.
    std::thread::Builder::new()
        .name("otlp-client".into())
        .spawn(move || {
            reqwest::blocking::Client::builder()
                .no_proxy()
                .timeout(timeout)
                .build()
        })
        .context("spawn the thread building the OTLP HTTP client")?
        .join()
        .map_err(|_| anyhow::anyhow!("building the OTLP HTTP client panicked"))?
        .context("build the OTLP HTTP client")
}

/// The attribute sets the SDK keeps per instrument unless a view says
/// otherwise (its `DEFAULT_CARDINALITY_LIMIT`).
const DEFAULT_CARDINALITY_LIMIT: usize = 2000;

/// The repositories the per-repository instruments have room for. Their
/// limits are fixed when the instruments are built, before the database is
/// connected, so they follow this budget, not the repositories there are:
/// far more than an administrator creates, at a few megabytes of maps the
/// SDK allocates up front. Deleted and renamed repositories count until the
/// restart, since cumulative series are never dropped.
pub const REPOSITORY_BUDGET: usize = 1000;

/// The attribute sets instrument `name` keeps before further ones land in
/// the SDK's overflow series: for an instrument that carries the
/// repository's name ([`forge_telemetry::PER_REPOSITORY_INSTRUMENTS`]), what
/// [`REPOSITORY_BUDGET`] repositories give it; never fewer than the SDK's
/// default, which every other instrument (and every one with
/// `telemetry.per_repository` off) keeps.
pub fn cardinality_limit(name: &str, per_repository: bool) -> usize {
    forge_telemetry::PER_REPOSITORY_INSTRUMENTS
        .iter()
        .find(|(instrument, _)| per_repository && *instrument == name)
        .map_or(DEFAULT_CARDINALITY_LIMIT, |(_, sets)| {
            (sets * REPOSITORY_BUDGET).max(DEFAULT_CARDINALITY_LIMIT)
        })
}

/// The meter provider `main` runs with, exporting to `exporter` every
/// `OTEL_METRIC_EXPORT_INTERVAL`: with `per_repository`
/// (`telemetry.per_repository`), a view gives each instrument that carries
/// the repository's name its [`cardinality_limit`], and an attribute set
/// that overflows a limit all the same is warned about ([`WarnOnOverflow`]).
pub fn meter_provider(
    per_repository: bool,
    resource: Resource,
    exporter: impl PushMetricExporter,
) -> SdkMeterProvider {
    let mut builder = SdkMeterProvider::builder()
        .with_resource(resource)
        .with_periodic_exporter(WarnOnOverflow {
            inner: exporter,
            per_repository,
            warned: Mutex::default(),
        });
    if per_repository {
        builder = builder.with_view(|instrument: &sdk_metrics::Instrument| {
            let limit = cardinality_limit(instrument.name(), true);
            // The other instruments keep the SDK's stream.
            (limit != DEFAULT_CARDINALITY_LIMIT)
                .then(|| {
                    // A stream of the instrument's own name, unit, description
                    // and buckets: only the limit differs.
                    Stream::builder().with_cardinality_limit(limit).build().ok()
                })
                .flatten()
        });
    }
    builder.build()
}

/// The attribute the SDK gives the one series that holds what was recorded
/// with an attribute set past the instrument's cardinality limit.
const OVERFLOW_ATTRIBUTE: &str = "otel.metric.overflow";

/// A metric exporter that warns, once per instrument, when an export holds
/// the SDK's overflow series ([`OVERFLOW_ATTRIBUTE`]): the SDK says nothing,
/// and what lands there is counted without its repository, status or
/// outcome, so the alerts and panels by those attributes miss it.
struct WarnOnOverflow<E> {
    inner: E,
    /// Whether the per-repository limits apply (`telemetry.per_repository`).
    per_repository: bool,
    /// The instruments warned about.
    warned: Mutex<HashSet<String>>,
}

impl<E> WarnOnOverflow<E> {
    /// Warn about the instruments of `metrics` that overflowed since the
    /// last warning.
    fn warn(&self, metrics: &ResourceMetrics) {
        for name in overflowed(metrics) {
            let mut warned = self.warned.lock().unwrap_or_else(PoisonError::into_inner);
            if warned.contains(name) {
                continue;
            }
            warned.insert(name.to_string());
            drop(warned);
            let limit = cardinality_limit(name, self.per_repository);
            if limit == DEFAULT_CARDINALITY_LIMIT {
                tracing::warn!(
                    instrument = name,
                    limit,
                    "a metric has more attribute sets than its limit: further ones are counted                      in one series, otel.metric.overflow=true, without their attributes"
                );
            } else {
                tracing::warn!(
                    instrument = name,
                    limit,
                    repositories = REPOSITORY_BUDGET,
                    "a per-repository metric has more attribute sets than its limit, which has                      room for this many repositories: further ones are counted in one series,                      otel.metric.overflow=true, without their repository, so alerts and panels                      by repository miss them. Restart Forge to drop the series of deleted                      repositories, or turn telemetry.per_repository off"
                );
            }
        }
    }
}

impl<E: PushMetricExporter> PushMetricExporter for WarnOnOverflow<E> {
    fn export(
        &self,
        metrics: &ResourceMetrics,
    ) -> impl std::future::Future<Output = OTelSdkResult> + Send {
        self.warn(metrics);
        self.inner.export(metrics)
    }

    fn force_flush(&self) -> OTelSdkResult {
        self.inner.force_flush()
    }

    fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
        self.inner.shutdown_with_timeout(timeout)
    }

    fn temporality(&self) -> Temporality {
        self.inner.temporality()
    }
}

/// The names of the metrics of `metrics` that hold the SDK's overflow
/// series.
fn overflowed(metrics: &ResourceMetrics) -> Vec<&str> {
    fn is_overflow<'a>(mut attributes: impl Iterator<Item = &'a KeyValue>) -> bool {
        attributes.any(|kv| kv.key.as_str() == OVERFLOW_ATTRIBUTE)
    }
    fn any_overflow<T>(data: &MetricData<T>) -> bool {
        match data {
            MetricData::Gauge(g) => g.data_points().any(|p| is_overflow(p.attributes())),
            MetricData::Sum(s) => s.data_points().any(|p| is_overflow(p.attributes())),
            MetricData::Histogram(h) => h.data_points().any(|p| is_overflow(p.attributes())),
            MetricData::ExponentialHistogram(h) => {
                h.data_points().any(|p| is_overflow(p.attributes()))
            }
        }
    }
    metrics
        .scope_metrics()
        .flat_map(|scope| scope.metrics())
        .filter(|metric| match metric.data() {
            AggregatedMetrics::F64(data) => any_overflow(data),
            AggregatedMetrics::U64(data) => any_overflow(data),
            AggregatedMetrics::I64(data) => any_overflow(data),
        })
        .map(|metric| metric.name())
        .collect()
}

/// The filter of the console log: `RUST_LOG` (default `info`), without the
/// spans meant for export.
pub fn console_log_filter() -> EnvFilter {
    rust_log().add_directive(
        format!("{}=off", forge_telemetry::TARGET)
            .parse()
            .expect("a valid directive"),
    )
}

/// Run `f` with the console log alone as this thread's `tracing` subscriber:
/// what starts before the process's subscriber exists (the configuration,
/// then [`Telemetry::new`], which the subscriber is built from) logs through
/// it. Without one, the warnings of that time went nowhere: the
/// OpenTelemetry SDK's about an `OTEL_*` value it cannot use, such as an
/// `OTEL_TRACES_SAMPLER_ARG` that is no number, which it replaces with its
/// default.
pub fn with_console_log<T>(f: impl FnOnce() -> T) -> T {
    use tracing_subscriber::layer::SubscriberExt;
    tracing::subscriber::with_default(
        tracing_subscriber::registry()
            .with(tracing_subscriber::fmt::layer().with_filter(console_log_filter())),
        f,
    )
}

/// The filter of the exported logs: what the console log prints, but never
/// the events of the export itself (OpenTelemetry, whose OTLP exporter logs
/// as `opentelemetry-otlp`, and the HTTP client it sends with), which would
/// feed back into it.
fn export_log_filter() -> impl Filter<Registry> + Send + Sync {
    console_log_filter().and(filter_fn(|metadata| {
        let target = metadata.target();
        !(target.starts_with("opentelemetry")
            || [
                "reqwest",
                "hyper",
                "hyper_util",
                "h2",
                "tower",
                ACQUIRE_TARGET,
            ]
            .iter()
            .any(|module| {
                target == *module
                    || target
                        .strip_prefix(module)
                        .is_some_and(|rest| rest.starts_with("::"))
            }))
    }))
}

/// `RUST_LOG`, default `info`.
fn rust_log() -> EnvFilter {
    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"))
}

/// Whether the environment variable `name` is `true`.
fn env_flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| v.trim().eq_ignore_ascii_case("true"))
}

/// Forge exports over OTLP/HTTP only: refuse an `OTEL_EXPORTER_OTLP_*_PROTOCOL`
/// that asks for gRPC, which would otherwise be sent HTTP.
fn refuse_grpc() -> anyhow::Result<()> {
    for var in [
        "OTEL_EXPORTER_OTLP_PROTOCOL",
        "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL",
        "OTEL_EXPORTER_OTLP_METRICS_PROTOCOL",
        "OTEL_EXPORTER_OTLP_LOGS_PROTOCOL",
    ] {
        if let Ok(protocol) = std::env::var(var) {
            let protocol = protocol.trim();
            if !protocol.is_empty() && protocol != "http/protobuf" {
                anyhow::bail!(
                    "{var}={protocol:?}: Forge exports OTLP over HTTP (http/protobuf, port \
                     4318); unset it or set it to http/protobuf"
                );
            }
        }
    }
    Ok(())
}

/// What the exported telemetry says about this process: the service name
/// `forge`, the version and revision, the host and an id of this instance,
/// each unless the environment says otherwise (`OTEL_RESOURCE_ATTRIBUTES`,
/// then `OTEL_SERVICE_NAME`).
pub fn resource() -> Resource {
    let mut defaults = vec![
        KeyValue::new("service.name", "forge"),
        KeyValue::new("service.version", env!("CARGO_PKG_VERSION")),
        KeyValue::new("service.instance.id", uuid::Uuid::new_v4().to_string()),
    ];
    if let Some(revision) = option_env!("FORGE_GIT_SHA") {
        defaults.push(KeyValue::new("vcs.ref.head.revision", revision));
    }
    if let Some(host) = crate::state::Instance::current().host {
        defaults.push(KeyValue::new("host.name", host));
    }
    let mut builder = Resource::builder_empty()
        .with_attributes(defaults)
        .with_detector(Box::new(TelemetryResourceDetector))
        .with_detector(Box::new(EnvResourceDetector::new()));
    if let Ok(name) = std::env::var("OTEL_SERVICE_NAME") {
        if !name.trim().is_empty() {
            builder = builder.with_service_name(name.trim().to_string());
        }
    }
    builder.build()
}

/// Read the process's state for the metrics at every collection.
pub fn install_live_source(state: &AppState) {
    let state = state.clone();
    live::set_source(move || snapshot(&state));
}

/// What a collection reads from the process.
pub fn snapshot(state: &AppState) -> live::Snapshot {
    let pool = &state.pool;
    let blob_cache = state.blob_store.cache().map(|cache| {
        let s = cache.stats();
        live::BlobCache {
            entries: s.entries,
            size_bytes: s.size_bytes,
            reserved_bytes: s.reserved_bytes,
            limit_bytes: s.limit_bytes,
            hits: s.hits,
            hit_bytes: s.hit_bytes,
            hits_while_store_down: s.hits_while_store_down,
            misses: s.misses,
            fills: s.fills,
            fill_failures: s.fill_failures,
            corrupt: s.corrupt,
            evictions: s.evictions,
            evicted_bytes: s.evicted_bytes,
            bypassed: s.bypassed,
            verifications: s.verifications,
        }
    });
    live::Snapshot {
        pool: Some(live::Pool {
            size: pool.size(),
            idle: u32::try_from(pool.num_idle()).unwrap_or(u32::MAX),
            max: pool.options().get_max_connections(),
        }),
        // The breaker comes with the blob cache.
        breaker_open: blob_cache
            .is_some()
            .then(|| state.blob_store.is_unavailable()),
        blob_cache,
        staging: state.cas.staging().usage(),
        backplane_connected: state.cache.backplane_subscribed(),
    }
}

/// The surface of a request for `path`, from the route it is served by.
/// `/repository/…` is narrowed to the repository's format by the handler
/// ([`forge_telemetry::http::plugin_surface`], a [`Surface`] response
/// extension); this is what a request is counted under without one.
fn surface_of(path: &str) -> Surface {
    let under = |prefix| is_under(path, prefix);
    if under(forge_format_api::IMAGES_MOUNT) {
        Surface::Oci
    } else if under("/repository") {
        Surface::Repository
    } else if under("/admin") {
        Surface::Admin
    } else if under("/browse") {
        Surface::Browse
    } else if under("/auth") || under("/.well-known") || under("/api") || under("/-/npm/v1/oidc") {
        Surface::Auth
    } else if matches!(path, "/healthz" | "/readyz" | "/version") {
        Surface::Health
    } else {
        Surface::Ui
    }
}

/// The secret path segment of a command-line client's login or logout, as a
/// span records it.
const SECRET_SEGMENT: &str = "{secret}";

/// `path` as a request's span (`url.path`) and the audit line of a package
/// mutation record it: a secret in the path, and whatever follows it,
/// replaced by [`SECRET_SEGMENT`]. The page that approves a web login
/// (`/cli-login/<secret>`) and the API behind it (`/auth/cli-login/<secret>`)
/// carry the secret that approves it; the URL npm polls (its `doneUrl`,
/// `/repository/<repo>/-/v1/login/done/<secret>`) carries the one that
/// collects the user's new token, once; `npm logout`
/// (`/repository/<repo>/-/user/token/<token>`) carries the API token it
/// revokes, which stays valid when the logout fails.
pub(crate) fn recorded_path(path: &str) -> Cow<'_, str> {
    let secret_at = ["/cli-login/", "/auth/cli-login/"]
        .into_iter()
        .find(|prefix| path.starts_with(prefix))
        .map(str::len)
        .or_else(|| {
            ["/-/v1/login/done/", "/-/user/token/"]
                .into_iter()
                .find_map(|segment| path.find(segment).map(|at| at + segment.len()))
        });
    match secret_at {
        Some(at) => Cow::Owned(format!("{}{SECRET_SEGMENT}", &path[..at])),
        None => Cow::Borrowed(path),
    }
}

/// The request headers, as the propagator reads them.
struct HeaderExtractor<'a>(&'a HeaderMap);

impl Extractor for HeaderExtractor<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(|k| k.as_str()).collect()
    }
}

/// The server span of `req`, a child of the trace its `traceparent` names,
/// with its path as [`recorded_path`] records it.
/// A health probe's is [`PROBE_SPAN`], which is never exported, nor is what
/// it does (the readiness checks, [`WithoutProbes`]): they would bury the
/// traces worth reading.
fn request_span(req: &Request, surface: Surface, route: Option<&str>) -> tracing::Span {
    if surface == Surface::Health {
        return tracing::info_span!(target: forge_telemetry::TARGET, PROBE_SPAN);
    }
    let method = forge_telemetry::http::method(req.method().as_str());
    let path = recorded_path(req.uri().path());
    let span = tracing::info_span!(
        target: forge_telemetry::TARGET,
        "HTTP request",
        otel.name = %match route {
            Some(route) => format!("{method} {route}"),
            None => method.to_string(),
        },
        otel.kind = "server",
        otel.status_code = tracing::field::Empty,
        "http.request.method" = method,
        "http.route" = route,
        "url.path" = path.as_ref(),
        "user_agent.original" = req
            .headers()
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok()),
        // Recorded with the answer: the handler narrows it to the format.
        "forge.surface" = tracing::field::Empty,
        "http.response.status_code" = tracing::field::Empty,
    );
    let parent = opentelemetry::global::get_text_map_propagator(|propagator| {
        propagator.extract(&HeaderExtractor(req.headers()))
    });
    // Fails only without the trace export, when the span goes nowhere.
    let _ = span.set_parent(parent);
    span
}

/// The name of a health probe's span.
const PROBE_SPAN: &str = "health probe";

/// A span the trace export leaves out: a health probe's ([`PROBE_SPAN`]) or
/// one beneath it.
struct Unexported;

/// The trace export's layer, without the spans of health probes and the
/// spans beneath them, whatever the sampler: the export never hears of
/// them. Dropping only the probe's span would make its children roots,
/// which a sampler that is not parent-based samples.
struct WithoutProbes<L>(L);

impl<L> WithoutProbes<L> {
    /// Whether the span `id` is left out.
    fn unexported<S>(
        id: &tracing::span::Id,
        ctx: &tracing_subscriber::layer::Context<'_, S>,
    ) -> bool
    where
        S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    {
        ctx.span(id)
            .is_some_and(|span| span.extensions().get::<Unexported>().is_some())
    }
}

impl<S, L> Layer<S> for WithoutProbes<L>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    L: Layer<S>,
{
    fn on_register_dispatch(&self, subscriber: &tracing::Dispatch) {
        self.0.on_register_dispatch(subscriber);
    }

    fn on_layer(&mut self, subscriber: &mut S) {
        self.0.on_layer(subscriber);
    }

    fn register_callsite(
        &self,
        metadata: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        self.0.register_callsite(metadata)
    }

    fn enabled(
        &self,
        metadata: &tracing::Metadata<'_>,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        self.0.enabled(metadata, ctx)
    }

    fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
        self.0.max_level_hint()
    }

    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        // The parent as the export finds it.
        let parent = if let Some(parent) = attrs.parent() {
            ctx.span(parent)
        } else if attrs.is_contextual() {
            ctx.lookup_current()
        } else {
            None
        };
        let beneath_a_probe =
            parent.is_some_and(|parent| parent.extensions().get::<Unexported>().is_some());
        if beneath_a_probe || attrs.metadata().name() == PROBE_SPAN {
            if let Some(span) = ctx.span(id) {
                span.extensions_mut().replace(Unexported);
            }
            return;
        }
        self.0.on_new_span(attrs, id, ctx);
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if !Self::unexported(id, &ctx) {
            self.0.on_record(id, values, ctx);
        }
    }

    fn on_follows_from(
        &self,
        id: &tracing::span::Id,
        follows: &tracing::span::Id,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if !Self::unexported(id, &ctx) && !Self::unexported(follows, &ctx) {
            self.0.on_follows_from(id, follows, ctx);
        }
    }

    fn event_enabled(
        &self,
        event: &tracing::Event<'_>,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        self.0.event_enabled(event, ctx)
    }

    fn on_event(&self, event: &tracing::Event<'_>, ctx: tracing_subscriber::layer::Context<'_, S>) {
        let in_probe = event
            .parent()
            .map(|parent| Self::unexported(parent, &ctx))
            .unwrap_or_else(|| {
                event.is_contextual()
                    && ctx
                        .lookup_current()
                        .is_some_and(|span| span.extensions().get::<Unexported>().is_some())
            });
        if !in_probe {
            self.0.on_event(event, ctx);
        }
    }

    fn on_enter(&self, id: &tracing::span::Id, ctx: tracing_subscriber::layer::Context<'_, S>) {
        if !Self::unexported(id, &ctx) {
            self.0.on_enter(id, ctx);
        }
    }

    fn on_exit(&self, id: &tracing::span::Id, ctx: tracing_subscriber::layer::Context<'_, S>) {
        if !Self::unexported(id, &ctx) {
            self.0.on_exit(id, ctx);
        }
    }

    fn on_close(&self, id: tracing::span::Id, ctx: tracing_subscriber::layer::Context<'_, S>) {
        if !Self::unexported(&id, &ctx) {
            self.0.on_close(id, ctx);
        }
    }

    fn on_id_change(
        &self,
        old: &tracing::span::Id,
        new: &tracing::span::Id,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        self.0.on_id_change(old, new, ctx);
    }

    // `OpenTelemetrySpanExt` finds the export's layer by downcasting.
    unsafe fn downcast_raw(&self, id: std::any::TypeId) -> Option<*const ()> {
        if id == std::any::TypeId::of::<Self>() {
            Some(self as *const Self as *const ())
        } else {
            // SAFETY: the inner layer answers for its own types.
            unsafe { self.0.downcast_raw(id) }
        }
    }
}

/// Middleware of the main listener: the request's server span and its
/// metrics, the size of its response body, and its count in the traffic
/// statistics ([`forge_traffic`]).
pub async fn track(State(recorder): State<Arc<Recorder>>, req: Request, next: Next) -> Response {
    let surface = surface_of(req.uri().path());
    let method = forge_telemetry::http::method(req.method().as_str());
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_owned());
    let span = request_span(&req, surface, route.as_deref());
    // Health probes are no traffic.
    let counted = (surface != Surface::Health && recorder.enabled()).then(|| {
        let area = crate::traffic::area_of(req.uri().path());
        Counted {
            slot: forge_traffic::Slot::new(),
            area,
            path: crate::traffic::counted_path(area, req.uri().path()),
            recorder,
        }
    });
    let started = Instant::now();
    let active = forge_telemetry::http::Active::start(method);
    let run = next.run(req).instrument(span.clone());
    let mut response = match &counted {
        Some(counted) => counted.slot.scope(run).await,
        None => run.await,
    };
    drop(active);
    let surface = response
        .extensions_mut()
        .remove::<Surface>()
        .unwrap_or(surface);
    let status = response.status().as_u16();
    span.record("forge.surface", surface.as_str());
    span.record("http.response.status_code", status);
    if status >= 500 {
        span.record("otel.status_code", "ERROR");
    }
    forge_telemetry::http::request(surface, method, status, started.elapsed());
    response.map(|inner| {
        Body::new(CountingBody {
            inner,
            surface,
            method,
            status,
            bytes: 0,
            counted,
            _span: span,
        })
    })
}

/// A request to count in the traffic statistics once its body is sent.
struct Counted {
    recorder: Arc<Recorder>,
    /// What it asked for, and the path it is counted under, unless a
    /// repository is noted.
    area: forge_traffic::Area,
    path: String,
    /// What the layers inside noted.
    slot: forge_traffic::Slot,
}

/// A response body that counts the bytes it yields: their total is
/// recorded, and the request's span ends, when the body is done or
/// dropped (a client that went away).
struct CountingBody {
    inner: Body,
    surface: Surface,
    method: &'static str,
    status: u16,
    bytes: u64,
    counted: Option<Counted>,
    _span: tracing::Span,
}

impl http_body::Body for CountingBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let polled = Pin::new(&mut self.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &polled {
            if let Some(data) = frame.data_ref() {
                let len = data.len() as u64;
                self.bytes += len;
            }
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for CountingBody {
    fn drop(&mut self) {
        forge_telemetry::http::response_size(self.surface, self.method, self.status, self.bytes);
        if let Some(counted) = self.counted.take() {
            counted.recorder.record(forge_traffic::Event {
                at: chrono::Utc::now(),
                bytes: self.bytes,
                outside: forge_traffic::Outside {
                    area: counted.area,
                    path: counted.path,
                    status: self.status,
                },
                noted: counted.slot.take(),
            });
        }
    }
}

/// The inventory worker: count what this instance's database holds every
/// `interval` ([`count_inventory`]).
pub fn spawn_inventory(state: AppState, interval: Duration) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let run = forge_telemetry::workers::Run::start(INVENTORY_WORKER);
            let result = count_inventory(&state).instrument(run.span()).await;
            if let Err(e) = &result {
                tracing::warn!(error = %e, "counting the inventory for the metrics failed");
            }
            run.finish(result.is_ok());
        }
    })
}

/// The inventory worker's name (`forge.worker`).
pub const INVENTORY_WORKER: &str = "metrics-inventory";

/// Count the repositories (by format and kind, with each one's versions and
/// stored bytes) and the outbox backlog, and publish them to the metrics.
pub async fn count_inventory(state: &AppState) -> anyhow::Result<()> {
    let pool = &state.pool;
    let (pending, due, oldest_due_age_seconds): (i64, i64, f64) = sqlx::query_as(
        "SELECT count(*), \
                count(*) FILTER (WHERE available_at <= now()), \
                COALESCE(EXTRACT(EPOCH FROM now() - min(available_at) \
                    FILTER (WHERE available_at <= now()))::float8, 0) \
         FROM blob_outbox WHERE processed_at IS NULL",
    )
    .fetch_one(pool)
    .await?;
    storage::publish_outbox(storage::OutboxBacklog {
        pending: u64::try_from(pending).unwrap_or_default(),
        due: u64::try_from(due).unwrap_or_default(),
        oldest_due_age_seconds,
    });

    let mut counts = Vec::new();
    for repo in forge_db::repository_dao::list_repositories(pool).await? {
        let (versions, bytes) = if repo.kind() == RepoKind::Group {
            (None, None)
        } else {
            let format = state.formats.for_repository(&repo).ok();
            let (versions, bytes) = if format.as_ref().is_some_and(|f| f.stores_images()) {
                (
                    sqlx::query_scalar::<_, i64>(
                        "SELECT count(*) FROM oci_tag WHERE repository_id = $1",
                    )
                    .bind(repo.id)
                    .fetch_one(pool)
                    .await?,
                    forge_db::oci_dao::repository_size(pool, repo.id).await?,
                )
            } else if format.as_ref().is_some_and(|f| f.stores_files()) {
                (
                    sqlx::query_scalar::<_, i64>(
                        "SELECT count(*) FROM raw_file WHERE repository_id = $1",
                    )
                    .bind(repo.id)
                    .fetch_one(pool)
                    .await?,
                    forge_db::raw_dao::repository_size(pool, repo.id).await?,
                )
            } else {
                (
                    sqlx::query_scalar::<_, i64>(
                        "SELECT count(*) FROM component WHERE repository_id = $1",
                    )
                    .bind(repo.id)
                    .fetch_one(pool)
                    .await?,
                    forge_db::retention_dao::package_repository_size(pool, repo.id).await?,
                )
            };
            (
                Some(u64::try_from(versions).unwrap_or_default()),
                Some(bytes),
            )
        };
        counts.push(inventory::RepositoryCount {
            format: repo.format.clone(),
            kind: repo.kind().as_str().to_string(),
            name: repo.name.clone(),
            versions,
            bytes,
        });
    }
    inventory::publish(counts);
    Ok(())
}

/// A tracing layer that records the connection pool's acquire times
/// (`sqlx::pool::acquire` events, see [`forge_db::connect_with`]) into
/// `db.client.connection.wait_time`.
pub struct AcquireTimes;

/// The target of sqlx's acquire events.
pub const ACQUIRE_TARGET: &str = "sqlx::pool::acquire";

/// [`AcquireTimes`] on the pool's acquire events alone, for the process's
/// `tracing` subscriber; `None` without the metrics
/// ([`forge_telemetry::enabled`]: call it after [`Telemetry::install`]).
/// The pool emits those events only then ([`forge_db::connect_with`]), and
/// with no meter to record into the layer would only raise the
/// subscriber's level to `TRACE`.
pub fn acquire_times<S>() -> Option<
    tracing_subscriber::filter::Filtered<AcquireTimes, tracing_subscriber::filter::Targets, S>,
>
where
    S: tracing::Subscriber + for<'span> tracing_subscriber::registry::LookupSpan<'span>,
{
    forge_telemetry::enabled().then(|| {
        AcquireTimes.with_filter(
            tracing_subscriber::filter::Targets::new()
                .with_target(ACQUIRE_TARGET, tracing::Level::TRACE),
        )
    })
}

impl<S: tracing::Subscriber> Layer<S> for AcquireTimes {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if event.metadata().target() != ACQUIRE_TARGET {
            return;
        }
        struct Seconds(Option<f64>);
        impl tracing::field::Visit for Seconds {
            fn record_f64(&mut self, field: &tracing::field::Field, value: f64) {
                if field.name() == "acquired_after_secs" {
                    self.0 = Some(value);
                }
            }
            fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
        }
        let mut seconds = Seconds(None);
        event.record(&mut seconds);
        if let Some(secs) = seconds.0.filter(|s| s.is_finite() && *s >= 0.0) {
            forge_telemetry::db::acquired(Duration::from_secs_f64(secs));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn surfaces_follow_the_routes() {
        assert_eq!(surface_of("/v2/"), Surface::Oci);
        assert_eq!(surface_of("/v2/team/app/manifests/1"), Surface::Oci);
        assert_eq!(
            surface_of("/repository/nuget/index.json"),
            Surface::Repository
        );
        assert_eq!(surface_of("/admin/repositories"), Surface::Admin);
        assert_eq!(surface_of("/admin/me"), Surface::Admin);
        assert_eq!(surface_of("/browse/repos"), Surface::Browse);
        assert_eq!(surface_of("/auth/login"), Surface::Auth);
        assert_eq!(surface_of("/.well-known/jwks.json"), Surface::Auth);
        assert_eq!(surface_of("/api/v2/token"), Surface::Auth);
        assert_eq!(surface_of("/healthz"), Surface::Health);
        assert_eq!(surface_of("/manage/repositories"), Surface::Ui);
        assert_eq!(surface_of("/v2x"), Surface::Ui);
        assert_eq!(surface_of("/"), Surface::Ui);
    }

    #[test]
    fn a_recorded_path_never_holds_a_cli_logins_secret() {
        for (path, recorded) in [
            ("/cli-login/s3cret", "/cli-login/{secret}"),
            ("/auth/cli-login/s3cret", "/auth/cli-login/{secret}"),
            (
                "/repository/npm/-/v1/login/done/s3cret",
                "/repository/npm/-/v1/login/done/{secret}",
            ),
            // `npm logout`'s token, in the request's path and in the part
            // of it after the repository that the audit line records.
            (
                "/repository/npm/-/user/token/s3cret",
                "/repository/npm/-/user/token/{secret}",
            ),
            ("/-/user/token/s3cret", "/-/user/token/{secret}"),
            // Whatever follows the secret goes with it.
            ("/cli-login/s3cret/x", "/cli-login/{secret}"),
            (
                "/repository/npm/-/v1/login/done/s3cret/",
                "/repository/npm/-/v1/login/done/{secret}",
            ),
        ] {
            assert_eq!(recorded_path(path), recorded, "{path}");
        }
        for path in [
            "/repository/nuget/flat/a/1.0.0/a.1.0.0.nupkg",
            "/repository/npm/-/v1/login",
            "/repository/npm/-/user/org.couchdb.user:alice",
            "/auth/cli-login",
            "/manage/repositories",
        ] {
            assert!(
                matches!(recorded_path(path), Cow::Borrowed(p) if p == path),
                "{path}"
            );
        }
    }

    #[test]
    fn the_export_never_logs_into_itself() {
        use tracing_subscriber::layer::SubscriberExt;

        /// Counts the events that reach it.
        struct Count(std::sync::Arc<std::sync::atomic::AtomicUsize>);
        impl Layer<Registry> for Count {
            fn on_event(
                &self,
                _: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, Registry>,
            ) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let subscriber =
            Registry::default().with(Count(seen.clone()).with_filter(export_log_filter()));
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(target: "opentelemetry-otlp", "export failed");
            tracing::error!(target: "opentelemetry_sdk", "export failed");
            tracing::warn!(target: "reqwest::connect", "refused");
            tracing::warn!(target: "hyper_util::client", "closed");
            tracing::warn!(target: "hyperion", "a crate of its own");
            tracing::warn!("Forge's own");
        });
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[test]
    fn a_grpc_protocol_is_refused() {
        // The only test of this binary touching these variables.
        std::env::set_var("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL", "grpc");
        let err = refuse_grpc().unwrap_err();
        assert!(
            err.to_string()
                .contains("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL"),
            "{err}"
        );
        std::env::set_var("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL", "http/protobuf");
        refuse_grpc().expect("http/protobuf is fine");
        std::env::remove_var("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL");
    }
}
