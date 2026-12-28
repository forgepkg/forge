//! S3-compatible blob object store.
//!
//! Wraps `aws-sdk-s3` with the configuration quirks needed to talk to
//! [versitygw](https://github.com/versity/versitygw) (and MinIO):
//!
//! * **Path-style addressing** — versitygw/MinIO expose buckets as
//!   `endpoint/bucket/key`, not `bucket.endpoint/key`.
//! * **Checksums disabled unless required** — aws-sdk-s3 1.x defaults to
//!   sending a `x-amz-checksum-crc32` (flexible checksum) on every upload.
//!   versitygw rejects or mishandles these, so we set both request and response
//!   checksum calculation to `WhenRequired`.
//! * **A completed multipart upload is confirmed** — versitygw answers a
//!   repeated `CompleteMultipartUpload` (the SDK's retry of one whose answer
//!   was lost) with success while the first call still assembles the object,
//!   so the object is looked for before the upload counts as done.
//!
//! CAS object keys use the layout
//! `blobs/sha256/{aa}/{bb}/{full-hash}/{incarnation}` where `aa`/`bb` are the
//! first two hex byte-pairs of the content's SHA-256. The incarnation suffix
//! fences delayed deletes after a fully garbage-collected blob is revived;
//! legacy rows without the suffix remain readable.

use std::ops::Range;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aws_sdk_s3::config::http::HttpResponse;
use aws_sdk_s3::config::{
    timeout::TimeoutConfig, BehaviorVersion, IdentityCache, Region, RequestChecksumCalculation,
    ResponseChecksumValidation, StalledStreamProtectionConfig,
};
use aws_sdk_s3::error::{ProvideErrorMetadata, SdkError};
use aws_sdk_s3::operation::create_bucket::CreateBucketError;
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::{
    BucketLocationConstraint, CompletedMultipartUpload, CompletedPart, CreateBucketConfiguration,
};
use aws_sdk_s3::Client;
use forge_telemetry::storage::{self as metrics, S3Call, S3Op, S3Outcome};
use tracing::Instrument;

use crate::blob_cache::BlobCache;
use crate::breaker::CircuitBreaker;
use crate::credentials::{self, S3Credentials};

/// Errors raised by the blob store.
#[derive(Debug, thiserror::Error)]
pub enum S3Error {
    #[error("s3 error: {0}")]
    S3(String),
    /// S3 cannot be reached: the circuit breaker is open, or the call failed
    /// to connect, timed out or got a `5xx`. Only raised with the local blob
    /// cache enabled ([`BlobStore::with_cache`]), where the caller answers
    /// "try again later" instead of a server error.
    #[error("object store unavailable: {0}")]
    Unavailable(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

impl S3Error {
    /// Whether S3 could not be reached ([`S3Error::Unavailable`]).
    pub fn is_unavailable(&self) -> bool {
        matches!(self, S3Error::Unavailable(_))
    }
}

/// Dedup strategy for [`BlobStore::put_if_absent`].
///
/// A conditional PUT (`If-None-Match: *`) folds the existence check into the
/// upload itself: one round trip instead of HEAD + PUT, with the backend
/// answering `412 Precondition Failed` when the object already exists (a dedup
/// hit). AWS S3, MinIO and versitygw (v1.4.1, which CI and the dev setup run)
/// support this; a backend that does not answers `501 NotImplemented`. This is
/// purely an optimization — keys are content-addressed, so observable
/// behavior is identical on every path.
///
/// A backend may answer the `412` before it reads the body and close the
/// connection (versitygw does), which can break the connection while the body
/// is still being sent. Such a put is settled by HEAD-then-PUT, in every mode.
/// Bodies of 8 MiB and more always take HEAD-then-PUT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConditionalWrites {
    /// Try the conditional PUT; on a `NotImplemented`/501-style rejection,
    /// permanently (for the process lifetime) fall back to HEAD-then-PUT and
    /// retry the failed put on that path.
    #[default]
    Auto,
    /// Always use the conditional PUT. A backend without support surfaces the
    /// `NotImplemented` error to the caller (a misconfiguration to fix, not
    /// silently paper over).
    On,
    /// Always use HEAD-then-PUT (the pre-conditional-writes behavior).
    Off,
}

/// The answer of [`BlobStore::list`].
#[derive(Debug, Clone, Default)]
pub struct Listing {
    pub objects: Vec<ListedObject>,
    /// The common prefixes, each ending with the delimiter.
    pub prefixes: Vec<String>,
}

/// An object [`BlobStore::list`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedObject {
    pub key: String,
    pub size: u64,
    /// Changes whenever the object is replaced.
    pub etag: Option<String>,
}

/// Connection + behavior configuration for [`BlobStore`]. `Debug` omits the
/// secret key.
#[derive(Debug, Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    /// Where the credentials come from: static keys, the AWS default chain,
    /// or STS web identity.
    pub credentials: S3Credentials,
    /// Path-style addressing (true for versitygw/MinIO, false for real AWS S3).
    pub force_path_style: bool,
    /// Bodies at or above this many bytes are uploaded via multipart, and so
    /// is every body of 5 GiB and more, the most S3 takes in one PUT.
    pub multipart_threshold: u64,
    /// `If-None-Match: *` dedup PUTs: auto-detect / force on / force off.
    pub conditional_writes: ConditionalWrites,
}

/// S3 connect deadline.
const S3_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Maximum wait for response data from S3 (first byte / between reads).
const S3_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// How long S3 may take over a request that stores data.
///
/// The SDK's read timeout runs from the start of a request, so it covers
/// sending the body too, and a `CompleteMultipartUpload` is answered only once
/// the object is assembled, which means copying every part on some backends
/// (versitygw's posix one). Both take as long as the data is large: one fixed
/// timeout cuts off large uploads to slow storage, and the SDK then sends all
/// of it again.
#[derive(Debug, Clone, Copy)]
struct TransferLimits {
    /// The wait for an answer, on top of the time the data may take.
    answer: Duration,
    /// The slowest storage an upload is waited for, in bytes per second.
    min_rate: u64,
    /// How long the backend may stop reading a body before the attempt is
    /// given up. The SDK's own default is 5 s, which a busy network
    /// file system exceeds.
    stall: Duration,
}

impl Default for TransferLimits {
    fn default() -> Self {
        Self {
            answer: S3_READ_TIMEOUT,
            min_rate: 256 * 1024,
            stall: Duration::from_secs(60),
        }
    }
}

impl TransferLimits {
    /// How long one request that stores `size` bytes may take.
    fn timeout(&self, size: u64) -> Duration {
        self.answer + Duration::from_secs(size / self.min_rate)
    }

    /// The client configuration of one request that stores `size` bytes.
    fn config(&self, size: u64) -> aws_sdk_s3::config::Builder {
        aws_sdk_s3::Config::builder()
            .timeout_config(
                TimeoutConfig::builder()
                    .connect_timeout(S3_CONNECT_TIMEOUT)
                    .read_timeout(self.timeout(size))
                    .build(),
            )
            .stalled_stream_protection(
                StalledStreamProtectionConfig::enabled()
                    .grace_period(self.stall)
                    .build(),
            )
    }
}

/// A content-addressed object store over an S3-compatible backend.
#[derive(Debug, Clone)]
pub struct BlobStore {
    client: Client,
    bucket: String,
    /// The configured region, which a created bucket is placed in.
    region: String,
    multipart_threshold: u64,
    limits: TransferLimits,
    conditional_writes: ConditionalWrites,
    /// Sticky latch for [`ConditionalWrites::Auto`]: set once the backend
    /// rejects `If-None-Match` with `NotImplemented`, after which every
    /// `put_if_absent` uses HEAD-then-PUT for the rest of the process
    /// lifetime. Shared (`Arc`) so clones of the store learn the verdict too.
    conditional_unsupported: Arc<AtomicBool>,
    /// The local blob cache in front of reads ([`Self::with_cache`]).
    cache: Option<BlobCache>,
    /// Fails calls fast while S3 is down; installed with the cache.
    breaker: Option<Arc<CircuitBreaker>>,
}

/// S3's minimum part size for all but the final part of a multipart upload.
const MULTIPART_PART_SIZE: u64 = 8 * 1024 * 1024; // 8 MiB

/// The largest object S3 takes in one `PutObject`.
const MAX_SINGLE_PUT: u64 = 5 * 1024 * 1024 * 1024; // 5 GiB

/// Bodies at or above this many bytes are looked for with a HEAD before they
/// are sent. A conditional PUT saves smaller ones that round trip, but a
/// backend that answers its `412` and hangs up while the body is still on its
/// way makes the SDK send a good part of a large body, several times over,
/// for an object that is already there.
const HEAD_FIRST_SIZE: u64 = 8 * 1024 * 1024; // 8 MiB

/// The first pause between looks for the object of a completed multipart
/// upload ([`BlobStore::await_completed`]), doubled up to the longest.
const COMPLETED_POLL_FIRST: Duration = Duration::from_millis(50);
const COMPLETED_POLL_MAX: Duration = Duration::from_secs(1);

impl BlobStore {
    /// Build a store from [`S3Config`], wiring up the versitygw-friendly client.
    /// Nothing is fetched yet: temporary credentials are fetched by the first
    /// request that needs them.
    pub fn new(cfg: S3Config) -> Self {
        let s3_config = aws_sdk_s3::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new(cfg.region.clone()))
            .endpoint_url(cfg.endpoint)
            .credentials_provider(cfg.credentials.provider(&cfg.region))
            .identity_cache(
                IdentityCache::lazy()
                    .buffer_time(credentials::REFRESH_BEFORE_EXPIRY)
                    .build(),
            )
            .force_path_style(cfg.force_path_style)
            // versitygw chokes on the aws-sdk default flexible checksums; only
            // emit/verify them when the operation actually demands it.
            .request_checksum_calculation(RequestChecksumCalculation::WhenRequired)
            .response_checksum_validation(ResponseChecksumValidation::WhenRequired)
            // Bound a stalled object store: connect, and the wait for response
            // data. No total-operation deadline — multi-hundred-MiB package
            // transfers must be allowed to take as long as they keep moving.
            // Requests that store data have limits of their own
            // ([`TransferLimits`]).
            .timeout_config(
                TimeoutConfig::builder()
                    .connect_timeout(S3_CONNECT_TIMEOUT)
                    .read_timeout(S3_READ_TIMEOUT)
                    .build(),
            )
            .build();

        Self {
            client: Client::from_conf(s3_config),
            bucket: cfg.bucket,
            region: cfg.region,
            multipart_threshold: cfg.multipart_threshold.min(MAX_SINGLE_PUT),
            limits: TransferLimits::default(),
            conditional_writes: cfg.conditional_writes,
            conditional_unsupported: Arc::new(AtomicBool::new(false)),
            cache: None,
            breaker: None,
        }
    }

    /// Put the local blob `cache` in front of reads ([`Self::open`]), write
    /// uploads through to it, and evict what [`Self::delete_blob`] deletes.
    /// Also installs a [`CircuitBreaker`]: while S3 is down, calls fail at
    /// once with [`S3Error::Unavailable`] instead of waiting for a timeout,
    /// and cached blobs are served as usual.
    pub fn with_cache(self, cache: BlobCache) -> Self {
        self.with_cache_and_breaker(cache, CircuitBreaker::default())
    }

    /// [`Self::with_cache`] with an explicitly tuned breaker (tests).
    pub fn with_cache_and_breaker(mut self, cache: BlobCache, breaker: CircuitBreaker) -> Self {
        self.cache = Some(cache);
        self.breaker = Some(Arc::new(breaker));
        self
    }

    /// The local blob cache, if enabled.
    pub fn cache(&self) -> Option<&BlobCache> {
        self.cache.as_ref()
    }

    /// Whether S3 is currently known to be down (the breaker is open).
    pub fn is_unavailable(&self) -> bool {
        self.breaker.as_ref().is_some_and(|b| b.is_open())
    }

    /// Fail fast while the breaker is open (counted as `op` refused).
    fn admit(&self, op: S3Op) -> Result<(), S3Error> {
        match &self.breaker {
            Some(breaker) if !breaker.admit() => {
                metrics::s3_operation(op, S3Outcome::BreakerOpen, Duration::ZERO);
                Err(S3Error::Unavailable(
                    "the object store is down (failing fast until it answers again)".into(),
                ))
            }
            _ => Ok(()),
        }
    }

    /// Report a call's outcome to the breaker, and the call, `op` sent at
    /// `started`, to the metrics.
    fn observe<T, E>(&self, call: S3Call, result: &Result<T, SdkError<E, HttpResponse>>) {
        call.finish(s3_outcome(result));
        if let Some(breaker) = &self.breaker {
            match result {
                Err(e) if is_unreachable(e) => breaker.record_failure(),
                _ => breaker.record_success(),
            }
        }
    }

    /// Convert an SDK error: [`S3Error::Unavailable`] when S3 could not be
    /// reached and the breaker is installed. A call that failed for want of
    /// credentials says so, naming the credential source.
    fn error<E: std::fmt::Debug>(&self, e: SdkError<E, HttpResponse>) -> S3Error {
        if let Some(failure) = credentials::failure(&e) {
            return if self.breaker.is_some() && failure.is_unreachable() {
                S3Error::Unavailable(failure.to_string())
            } else {
                S3Error::S3(failure.to_string())
            };
        }
        if self.breaker.is_some() && is_unreachable(&e) {
            S3Error::Unavailable(format!("{e:?}"))
        } else {
            S3Error::S3(format!("{e:?}"))
        }
    }

    /// Run one SDK call, `op`: report it to the breaker and the metrics and
    /// convert its error.
    async fn call<T, E: std::fmt::Debug>(
        &self,
        op: S3Op,
        call: impl std::future::Future<Output = Result<T, SdkError<E, HttpResponse>>>,
    ) -> Result<T, S3Error> {
        let s3_call = S3Call::start(op, &self.bucket);
        let result = call.instrument(s3_call.span()).await;
        self.observe(s3_call, &result);
        result.map_err(|e| self.error(e))
    }

    /// Readiness probe: the bucket is reachable with the configured
    /// credentials.
    pub async fn ping(&self) -> Result<(), S3Error> {
        self.admit(S3Op::HeadBucket)?;
        self.call(
            S3Op::HeadBucket,
            self.client.head_bucket().bucket(&self.bucket).send(),
        )
        .await
        .map(|_| ())
    }

    /// Create the bucket if it does not already exist.
    ///
    /// versitygw's posix backend needs the bucket directory to exist before any
    /// object operation. A bucket that already exists and that these
    /// credentials can reach is success. A new bucket is created in the
    /// configured region: outside `us-east-1`, AWS refuses a `CreateBucket`
    /// without that `LocationConstraint` (versitygw and MinIO ignore it). A
    /// name another account owns (`BucketAlreadyExists`, and still not
    /// reachable) is an error that names the bucket; counting it as created
    /// let the server start with `/readyz` failing for no stated reason.
    pub async fn ensure_bucket(&self) -> Result<(), S3Error> {
        self.admit(S3Op::HeadBucket)?;
        // Fast path: bucket already there.
        let call = S3Call::start(S3Op::HeadBucket, &self.bucket);
        let head = self
            .client
            .head_bucket()
            .bucket(&self.bucket)
            .send()
            .instrument(call.span())
            .await;
        self.observe(call, &head);
        match head {
            Ok(_) => return Ok(()),
            // Without credentials a create cannot succeed either.
            Err(e) if credentials::failure(&e).is_some() => return Err(self.error(e)),
            Err(_) => {}
        }
        let mut create = self.client.create_bucket().bucket(&self.bucket);
        if let Some(config) = create_bucket_configuration(&self.region) {
            create = create.create_bucket_configuration(config);
        }
        let call = S3Call::start(S3Op::CreateBucket, &self.bucket);
        let created = create.send().instrument(call.span()).await;
        self.observe(call, &created);
        let err = match created {
            Ok(_) => return Ok(()),
            Err(e) => e,
        };
        match err.as_service_error() {
            // Ours already (a concurrent start created it).
            Some(CreateBucketError::BucketAlreadyOwnedByYou(_)) => Ok(()),
            // Taken, by another account unless these credentials can reach
            // it now (some backends answer this to a concurrent create).
            Some(CreateBucketError::BucketAlreadyExists(_)) => {
                let call = S3Call::start(S3Op::HeadBucket, &self.bucket);
                let reachable = self
                    .client
                    .head_bucket()
                    .bucket(&self.bucket)
                    .send()
                    .instrument(call.span())
                    .await;
                self.observe(call, &reachable);
                if reachable.is_ok() {
                    Ok(())
                } else {
                    Err(bucket_taken(&self.bucket))
                }
            }
            _ => Err(match self.error(err) {
                S3Error::S3(e) => S3Error::S3(format!("create S3 bucket {:?}: {e}", self.bucket)),
                unavailable => unavailable,
            }),
        }
    }

    /// Return whether an object exists at `key`.
    pub async fn head(&self, key: &str) -> Result<bool, S3Error> {
        self.admit(S3Op::Head)?;
        self.head_object(key).await
    }

    /// [`Self::head`] without the breaker's admission (the caller's
    /// operation was admitted already).
    async fn head_object(&self, key: &str) -> Result<bool, S3Error> {
        let call = S3Call::start(S3Op::Head, &self.bucket);
        let result = self
            .client
            .head_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .instrument(call.span())
            .await;
        self.observe(call, &result);
        match result {
            Ok(_) => Ok(true),
            Err(e) => {
                if is_not_found(&e) {
                    Ok(false)
                } else {
                    Err(self.error(e))
                }
            }
        }
    }

    /// Upload the file at `path` to `key`, but only if no object already exists
    /// there (content-addressed dedup — identical content yields an identical
    /// key, so a pre-existing object is byte-identical).
    ///
    /// Returns `true` if an upload happened, `false` if the object was already
    /// present (dedup hit). Bodies at/above the multipart threshold use a
    /// multipart upload.
    ///
    /// Bodies under 8 MiB (`HEAD_FIRST_SIZE`) may use a conditional PUT
    /// (`If-None-Match: *`) instead of HEAD-then-PUT, per
    /// [`ConditionalWrites`]; the two paths are observably identical, the
    /// conditional one just saves a round trip.
    ///
    /// The upload is boxed: the SDK's request futures are large, and a caller
    /// would otherwise hold one inline, and so would every future awaiting
    /// it, up the whole request (a deep stack in a debug build).
    pub fn put_if_absent<'a>(
        &'a self,
        key: &'a str,
        path: &'a Path,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, S3Error>> + Send + 'a>>
    {
        Box::pin(self.upload_if_absent(key, path))
    }

    /// [`Self::put_if_absent`], unboxed.
    async fn upload_if_absent(&self, key: &str, path: &Path) -> Result<bool, S3Error> {
        self.admit(S3Op::Put)?;
        let size = tokio::fs::metadata(path).await?.len();

        // Multipart bodies always take the HEAD-then-PUT path: `If-None-Match`
        // applies to `PutObject` (and on real AWS also to
        // `CompleteMultipartUpload`), but conditional *multipart* support is
        // far patchier across S3-compatible backends and a rejection would
        // only surface at `complete` time — after every part was already
        // uploaded. The dedup round-trip win matters for the high-volume
        // small-blob case, so large bodies stay on the simple path, the ones
        // sent in a single PUT too (`HEAD_FIRST_SIZE`).
        let multipart = size >= self.multipart_threshold;
        if multipart || size >= HEAD_FIRST_SIZE {
            if self.head_object(key).await? {
                return Ok(false);
            }
            if multipart {
                self.put_multipart(key, path, size).await?;
            } else {
                self.put_single(key, path, size).await?;
            }
            return Ok(true);
        }

        if self.conditional_put_enabled() {
            match self.put_conditional(key, path, size).await? {
                ConditionalPut::Uploaded => return Ok(true),
                ConditionalPut::AlreadyPresent => return Ok(false),
                ConditionalPut::Unsupported(err) => {
                    if self.conditional_writes == ConditionalWrites::On {
                        // `on` promises "never HEAD-then-PUT": surface the
                        // misconfiguration instead of papering over it.
                        return Err(err);
                    }
                    // `auto`: latch the fallback for the process lifetime and
                    // retry this put below on the unconditional path.
                    self.conditional_unsupported.store(true, Ordering::Relaxed);
                    tracing::warn!(
                        error = %err,
                        "s3 backend rejected If-None-Match (conditional write); \
                         falling back to HEAD-then-PUT for the process lifetime"
                    );
                }
                ConditionalPut::Conflict => {
                    // A concurrent conditional write is racing us on the same
                    // key with byte-identical content (content-addressed).
                    // Settle this put via the plain path; no latching — the
                    // backend evidently understood the header.
                    tracing::debug!(key, "conditional put conflict; retrying via HEAD-then-PUT");
                }
                ConditionalPut::ConnectionLost(error) => {
                    // Most likely a dedup hit whose `412` came before the
                    // body was read, but whether the object is there is
                    // unknown: settle this put via the plain path, which is
                    // safe because the content is the same (content-addressed).
                    // No latching — the backend did understand the header.
                    tracing::debug!(
                        key,
                        error,
                        "conditional put lost its connection; settling via HEAD-then-PUT"
                    );
                }
            }
        }

        if self.head_object(key).await? {
            return Ok(false);
        }
        self.put_single(key, path, size).await?;
        Ok(true)
    }

    /// Whether the next single-part `put_if_absent` should attempt the
    /// conditional (`If-None-Match: *`) PUT.
    fn conditional_put_enabled(&self) -> bool {
        match self.conditional_writes {
            ConditionalWrites::Off => false,
            ConditionalWrites::On => true,
            ConditionalWrites::Auto => !self.conditional_unsupported.load(Ordering::Relaxed),
        }
    }

    /// One conditional PUT attempt. Maps the interesting backend answers
    /// (412 / NotImplemented / 409) and a connection lost while the request
    /// was sent into [`ConditionalPut`]; anything else is a real error. Boxed,
    /// like [`Self::put_if_absent`].
    fn put_conditional<'a>(
        &'a self,
        key: &'a str,
        path: &'a Path,
        size: u64,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ConditionalPut, S3Error>> + Send + 'a>,
    > {
        Box::pin(self.send_conditional(key, path, size))
    }

    /// [`Self::put_conditional`], unboxed.
    async fn send_conditional(
        &self,
        key: &str,
        path: &Path,
        size: u64,
    ) -> Result<ConditionalPut, S3Error> {
        let body = body_from_path(path).await?;
        let call = S3Call::start(S3Op::PutConditional, &self.bucket);
        let result = self
            .client
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            .if_none_match("*")
            .body(body)
            .customize()
            .config_override(self.limits.config(size))
            .send()
            .instrument(call.span())
            .await;
        if let Err(e) = &result {
            if connection_lost(e) {
                // Left out of the breaker: the HEAD that settles this put
                // next tells it whether S3 answers.
                call.finish(s3_outcome(&result));
                return Ok(ConditionalPut::ConnectionLost(format!("{e:?}")));
            }
        }
        self.observe(call, &result);
        match result {
            Ok(_) => Ok(ConditionalPut::Uploaded),
            Err(e) if credentials::failure(&e).is_some() => Err(self.error(e)),
            Err(e) => {
                let msg = format!("{e:?}");
                match classify_conditional_put_error(&msg) {
                    CondPutError::PreconditionFailed => Ok(ConditionalPut::AlreadyPresent),
                    CondPutError::NotImplemented => {
                        Ok(ConditionalPut::Unsupported(S3Error::S3(msg)))
                    }
                    CondPutError::Conflict => Ok(ConditionalPut::Conflict),
                    CondPutError::Other => Err(self.error(e)),
                }
            }
        }
    }

    /// Single-shot unconditional PUT of `path` (already known to be `size`
    /// bytes) to `key`.
    async fn put_single(&self, key: &str, path: &Path, size: u64) -> Result<(), S3Error> {
        let body = body_from_path(path).await?;
        self.call(
            S3Op::Put,
            self.client
                .put_object()
                .bucket(&self.bucket)
                .key(key)
                .body(body)
                .customize()
                .config_override(self.limits.config(size))
                .send(),
        )
        .await?;
        Ok(())
    }

    /// Multipart upload of `path` (already known to be `size` bytes).
    ///
    /// Every exit except a successful `complete` aborts the upload so its parts
    /// do not linger (and bill) on the backend: a failed part upload or a
    /// failed `complete` aborts before the error is returned, and dropping the
    /// future mid-upload (client disconnect, request cancellation) aborts from
    /// a spawned task via [`MultipartAbortGuard`]. A process kill can still
    /// leave an incomplete upload behind; that is what the bucket's
    /// `AbortIncompleteMultipartUpload` lifecycle rule is for.
    async fn put_multipart(&self, key: &str, path: &Path, size: u64) -> Result<(), S3Error> {
        let create = self
            .call(
                S3Op::CreateMultipart,
                self.client
                    .create_multipart_upload()
                    .bucket(&self.bucket)
                    .key(key)
                    .send(),
            )
            .await?;
        let upload_id = create
            .upload_id()
            .ok_or_else(|| S3Error::S3("create_multipart_upload returned no upload_id".into()))?
            .to_string();
        let guard = MultipartAbortGuard {
            client: self.client.clone(),
            bucket: self.bucket.clone(),
            key: key.to_string(),
            upload_id: Some(upload_id.clone()),
        };

        let mut completed_parts: Vec<CompletedPart> = Vec::new();
        let mut part_number: i32 = 1;
        let mut offset: u64 = 0;

        let result: Result<(), S3Error> = async {
            while offset < size {
                let len = std::cmp::min(MULTIPART_PART_SIZE, size - offset);
                let body = ByteStream::read_from()
                    .path(path)
                    .offset(offset)
                    .length(aws_sdk_s3::primitives::Length::Exact(len))
                    .build()
                    .await
                    .map_err(|e| S3Error::S3(format!("multipart body slice: {e:?}")))?;

                let part = self
                    .call(
                        S3Op::UploadPart,
                        self.client
                            .upload_part()
                            .bucket(&self.bucket)
                            .key(key)
                            .upload_id(&upload_id)
                            .part_number(part_number)
                            .body(body)
                            .customize()
                            .config_override(self.limits.config(len))
                            .send(),
                    )
                    .await?;

                completed_parts.push(
                    CompletedPart::builder()
                        .part_number(part_number)
                        .set_e_tag(part.e_tag().map(|s| s.to_string()))
                        .build(),
                );

                offset += len;
                part_number += 1;
            }

            let completed = CompletedMultipartUpload::builder()
                .set_parts(Some(completed_parts))
                .build();
            self.call(
                S3Op::CompleteMultipart,
                self.client
                    .complete_multipart_upload()
                    .bucket(&self.bucket)
                    .key(key)
                    .upload_id(&upload_id)
                    .multipart_upload(completed)
                    .customize()
                    .config_override(self.limits.config(size))
                    .send(),
            )
            .await?;
            self.await_completed(key, size).await
        }
        .await;

        match result {
            Ok(()) => {
                guard.disarm();
                Ok(())
            }
            Err(e) => {
                // A failed `complete` can be ambiguous (the backend may have
                // completed before the response was lost), and so is one
                // whose object never appeared. Aborting is still safe:
                // aborting an already-completed upload is a no-op
                // (`NoSuchUpload`) that never removes the object.
                guard.abort().await;
                Err(e)
            }
        }
    }

    /// Wait until the object of the multipart upload just completed, `size`
    /// bytes, is at `key`.
    ///
    /// versitygw answers a `CompleteMultipartUpload` with success at once
    /// while an earlier call for the same upload still assembles the object,
    /// and the SDK sends such a call when it retries a complete whose answer
    /// was lost; the object appears when the first call links it. Callers
    /// read what they stored right after (a docker proxy streams the layer
    /// it fetched back to its client), so the upload is done only once the
    /// object is there, waited for as long as the answer to a complete.
    async fn await_completed(&self, key: &str, size: u64) -> Result<(), S3Error> {
        let wait = self.limits.timeout(size);
        let deadline = tokio::time::Instant::now() + wait;
        let mut pause = COMPLETED_POLL_FIRST;
        loop {
            if self.head_object(key).await? {
                return Ok(());
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(S3Error::S3(format!(
                    "multipart upload of {key} completed, but its object did not appear \
                     within {}s",
                    wait.as_secs()
                )));
            }
            tracing::debug!(key, "completed multipart upload not readable yet; waiting");
            tokio::time::sleep(pause.min(deadline - now)).await;
            pause = (pause * 2).min(COMPLETED_POLL_MAX);
        }
    }

    /// Fetch the object at `key` as a streaming [`ByteStream`], straight
    /// from S3 (reads of stored blobs go through [`Self::open`]).
    pub async fn get(&self, key: &str) -> Result<ByteStream, S3Error> {
        self.get_range(key, None).await
    }

    /// Fetch `range` (all of it for `None`) of the object at `key`, straight
    /// from S3. The range must be non-empty.
    pub async fn get_range(
        &self,
        key: &str,
        range: Option<Range<u64>>,
    ) -> Result<ByteStream, S3Error> {
        self.admit(S3Op::Get)?;
        let request = self.client.get_object().bucket(&self.bucket).key(key);
        let request = match range {
            Some(range) => request.range(format!(
                "bytes={}-{}",
                range.start,
                range.end.saturating_sub(1)
            )),
            None => request,
        };
        let out = self.call(S3Op::Get, request.send()).await?;
        Ok(out.body)
    }

    /// Store `body` at `key`, replacing what is there: for objects Forge
    /// rewrites (the traffic statistics), never for content-addressed blobs
    /// ([`Self::put_if_absent`]).
    pub async fn put_bytes(&self, key: &str, body: Vec<u8>) -> Result<(), S3Error> {
        self.admit(S3Op::Put)?;
        self.call(
            S3Op::Put,
            self.client
                .put_object()
                .bucket(&self.bucket)
                .key(key)
                .body(ByteStream::from(body))
                .send(),
        )
        .await
        .map(|_| ())
    }

    /// The whole object at `key`, or `None` when there is none.
    pub async fn get_bytes(&self, key: &str) -> Result<Option<bytes::Bytes>, S3Error> {
        self.admit(S3Op::Get)?;
        let call = S3Call::start(S3Op::Get, &self.bucket);
        let result = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .instrument(call.span())
            .await;
        self.observe(call, &result);
        let out = match result {
            Ok(out) => out,
            Err(e) if is_not_found(&e) => return Ok(None),
            Err(e) => return Err(self.error(e)),
        };
        let body = out
            .body
            .collect()
            .await
            .map_err(|e| S3Error::S3(format!("read {key}: {e}")))?;
        Ok(Some(body.into_bytes()))
    }

    /// The objects whose keys start with `prefix`. With `delimiter`, keys
    /// that continue past the next delimiter after the prefix are listed
    /// once each, as a common prefix (a "directory"), instead.
    pub async fn list(&self, prefix: &str, delimiter: Option<&str>) -> Result<Listing, S3Error> {
        let mut listing = Listing::default();
        let mut token: Option<String> = None;
        loop {
            self.admit(S3Op::List)?;
            let page = self
                .call(
                    S3Op::List,
                    self.client
                        .list_objects_v2()
                        .bucket(&self.bucket)
                        .prefix(prefix)
                        .set_delimiter(delimiter.map(str::to_string))
                        .set_continuation_token(token.take())
                        .send(),
                )
                .await?;
            listing
                .objects
                .extend(page.contents().iter().filter_map(|object| {
                    Some(ListedObject {
                        key: object.key()?.to_string(),
                        size: object
                            .size()
                            .and_then(|s| u64::try_from(s).ok())
                            .unwrap_or(0),
                        etag: object.e_tag().map(str::to_string),
                    })
                }));
            listing.prefixes.extend(
                page.common_prefixes()
                    .iter()
                    .filter_map(|p| p.prefix().map(str::to_string)),
            );
            match page.next_continuation_token() {
                Some(next) if page.is_truncated() == Some(true) => token = Some(next.to_string()),
                _ => return Ok(listing),
            }
        }
    }

    /// Delete the object at `key`. Idempotent: a missing object is `Ok(())`.
    pub async fn delete(&self, key: &str) -> Result<(), S3Error> {
        self.admit(S3Op::Delete)?;
        let call = S3Call::start(S3Op::Delete, &self.bucket);
        let result = self
            .client
            .delete_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .instrument(call.span())
            .await;
        self.observe(call, &result);
        match result {
            Ok(_) => Ok(()),
            Err(e) => {
                if is_not_found(&e) {
                    Ok(())
                } else if e.code() == Some("AccessDenied") {
                    Err(delete_denied(key))
                } else {
                    Err(self.error(e))
                }
            }
        }
    }

    /// Delete the object at `key` holding the blob `sha256`, and drop the
    /// blob from the local cache (garbage collection).
    pub async fn delete_blob(&self, sha256: &str, key: &str) -> Result<(), S3Error> {
        self.delete(key).await?;
        if let Some(cache) = &self.cache {
            cache.evict(sha256).await;
        }
        Ok(())
    }
}

/// The error for a delete S3 refused with `AccessDenied`: says what the
/// credentials lack, since the consequence (a blob whose bytes can never be
/// stored again) shows up far from the cause.
fn delete_denied(key: &str) -> S3Error {
    S3Error::S3(format!(
        "S3 refused to delete {key} (AccessDenied): Forge's credentials need s3:DeleteObject \
         on the bucket's objects; until then the blob stays reserved for deletion and \
         storing the same bytes again fails (see the deployment guide's S3 permissions)"
    ))
}

/// Aborts an in-progress multipart upload unless [disarmed](Self::disarm).
///
/// [`BlobStore::put_multipart`] awaits [`abort`](Self::abort) on its error
/// paths. If the upload future is instead dropped mid-flight (the request was
/// cancelled), `Drop` spawns the abort on the current Tokio runtime so the
/// parts uploaded so far are released promptly rather than waiting for the
/// bucket lifecycle rule.
struct MultipartAbortGuard {
    client: Client,
    bucket: String,
    key: String,
    /// `None` once the upload completed or was aborted.
    upload_id: Option<String>,
}

impl MultipartAbortGuard {
    /// The upload completed; nothing to abort.
    fn disarm(mut self) {
        self.upload_id = None;
    }

    /// Abort now (best-effort). Should this future itself be dropped before
    /// the request finishes, `Drop` still spawns the abort.
    async fn abort(mut self) {
        if let Some(upload_id) = self.upload_id.clone() {
            abort_multipart(&self.client, &self.bucket, &self.key, &upload_id).await;
            self.upload_id = None;
        }
    }
}

impl Drop for MultipartAbortGuard {
    fn drop(&mut self) {
        let Some(upload_id) = self.upload_id.take() else {
            return;
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                let client = self.client.clone();
                let bucket = std::mem::take(&mut self.bucket);
                let key = std::mem::take(&mut self.key);
                runtime.spawn(async move {
                    abort_multipart(&client, &bucket, &key, &upload_id).await;
                });
            }
            Err(_) => tracing::warn!(
                key = %self.key,
                upload_id = %upload_id,
                "multipart upload dropped outside a Tokio runtime; leaving it to the \
                 bucket's AbortIncompleteMultipartUpload lifecycle rule"
            ),
        }
    }
}

/// Best-effort `AbortMultipartUpload`; failures are logged, never returned (the
/// caller is already on an error or cancellation path).
async fn abort_multipart(client: &Client, bucket: &str, key: &str, upload_id: &str) {
    let call = S3Call::start(S3Op::AbortMultipart, bucket);
    let result = client
        .abort_multipart_upload()
        .bucket(bucket)
        .key(key)
        .upload_id(upload_id)
        .send()
        .instrument(call.span())
        .await;
    call.finish(s3_outcome(&result));
    if let Err(error) = result {
        tracing::warn!(
            key,
            upload_id,
            error = ?error,
            "failed to abort multipart upload; its parts stay on the backend until \
             the bucket's AbortIncompleteMultipartUpload lifecycle rule reclaims them"
        );
    }
}

/// Outcome of a single conditional (`If-None-Match: *`) PUT attempt.
enum ConditionalPut {
    /// 2xx — no object existed; the body was uploaded.
    Uploaded,
    /// 412 Precondition Failed — a (byte-identical) object already exists:
    /// the dedup hit, learned without a HEAD.
    AlreadyPresent,
    /// 501 NotImplemented — the backend does not support the conditional
    /// header. Carries the underlying error for `on` mode.
    Unsupported(S3Error),
    /// 409 ConditionalRequestConflict — a concurrent conditional write to the
    /// same key is in flight (AWS-only, transient).
    Conflict,
    /// The connection broke while the request was sent ([`connection_lost`]),
    /// so whether the object exists is unknown. Carries the error, for the
    /// log.
    ConnectionLost(String),
}

/// Classification of a failed conditional PUT, derived from the SDK error's
/// debug rendering (matching both the XML error code and the raw HTTP status,
/// in the same belt-and-braces style as [`is_not_found`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CondPutError {
    PreconditionFailed,
    NotImplemented,
    Conflict,
    Other,
}

/// Classify the debug rendering of a conditional-PUT [`SdkError`].
fn classify_conditional_put_error(msg: &str) -> CondPutError {
    if msg.contains("PreconditionFailed") || mentions_status(msg, 412) {
        CondPutError::PreconditionFailed
    } else if msg.contains("NotImplemented") || mentions_status(msg, 501) {
        CondPutError::NotImplemented
    } else if msg.contains("ConditionalRequestConflict") || mentions_status(msg, 409) {
        CondPutError::Conflict
    } else {
        CondPutError::Other
    }
}

/// Whether a conditional PUT failed because the connection broke while the
/// request was sent: a dispatch failure caused by `BrokenPipe`, a connection
/// reset or an aborted connection.
///
/// A backend that answers `412` before it reads the body and closes the
/// connection (versitygw does) makes the write of the rest of the body fail,
/// and hyper reports that instead of the answer:
/// `DispatchFailure(… hyper::Error(BodyWrite, Os { kind: BrokenPipe, .. }) …)`.
/// A connection that could not be made at all (refused, a timeout) is not
/// lost: the put stays an error.
fn connection_lost<E>(e: &SdkError<E, HttpResponse>) -> bool {
    if credentials::failure(e).is_some() {
        return false;
    }
    let SdkError::DispatchFailure(dispatch) = e else {
        return false;
    };
    if !dispatch.is_io() {
        return false;
    }
    let mut next: Option<&(dyn std::error::Error + 'static)> = dispatch
        .as_connector_error()
        .map(|c| c as &(dyn std::error::Error + 'static));
    while let Some(err) = next {
        if let Some(io) = err.downcast_ref::<std::io::Error>() {
            if matches!(
                io.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
            ) {
                return true;
            }
        }
        next = err.source();
    }
    false
}

/// Whether an SDK error debug rendering mentions the given HTTP status, in
/// either of the formats the smithy runtime uses (`status: 412` in some error
/// summaries, `StatusCode(412)` in raw-response debug output).
fn mentions_status(msg: &str, code: u16) -> bool {
    msg.contains(&format!("status: {code}")) || msg.contains(&format!("StatusCode({code})"))
}

/// Open `path` as a sized streaming body.
async fn body_from_path(path: &Path) -> Result<ByteStream, S3Error> {
    ByteStream::from_path(path).await.map_err(|e| {
        S3Error::S3(format!(
            "failed to read body from {}: {e:?}",
            path.display()
        ))
    })
}

/// Whether an SDK error means S3 could not be reached: no connection, a
/// timeout, an unreadable response, or a `5xx` other than `501` (a backend
/// refusing a feature answered, so it is up). Credentials that could not be
/// fetched count when their endpoint (e.g. STS) could not be reached, not
/// when it refused them.
fn is_unreachable<E>(e: &SdkError<E, HttpResponse>) -> bool {
    if let Some(failure) = credentials::failure(e) {
        return failure.is_unreachable();
    }
    match e {
        SdkError::DispatchFailure(_) | SdkError::TimeoutError(_) | SdkError::ResponseError(_) => {
            true
        }
        SdkError::ServiceError(se) => {
            matches!(se.raw().status().as_u16(), 500 | 502 | 503 | 504)
        }
        _ => false,
    }
}

/// How an S3 call ended, for the metrics.
fn s3_outcome<T, E>(result: &Result<T, SdkError<E, HttpResponse>>) -> S3Outcome {
    let Err(e) = result else {
        return S3Outcome::Ok;
    };
    if is_unreachable(e) {
        return S3Outcome::Unreachable;
    }
    match e.raw_response().map(|r| r.status().as_u16()) {
        Some(404) => S3Outcome::NotFound,
        Some(412) => S3Outcome::PreconditionFailed,
        _ => S3Outcome::Error,
    }
}

/// Whether an SDK error represents a 404 / NoSuchKey / NotFound.
fn is_not_found<E>(e: &SdkError<E, HttpResponse>) -> bool
where
    E: std::fmt::Debug,
{
    // Never a missing credentials file (an `io::ErrorKind::NotFound`).
    if credentials::failure(e).is_some() {
        return false;
    }
    if let SdkError::ServiceError(se) = e {
        // HEAD has no typed error body, so fall back to the HTTP status.
        let msg = format!("{:?}", se.err());
        if msg.contains("NotFound") || msg.contains("NoSuchKey") {
            return true;
        }
    }
    // Some backends surface 404 only via the raw response.
    let msg = format!("{e:?}");
    msg.contains("NotFound") || msg.contains("NoSuchKey") || msg.contains("status: 404")
}

/// The `CreateBucketConfiguration` that places a new bucket in `region`:
/// none for `us-east-1` (AWS refuses that constraint, it is the default) or
/// an unset region, the region as `LocationConstraint` otherwise.
fn create_bucket_configuration(region: &str) -> Option<CreateBucketConfiguration> {
    let region = region.trim();
    if region.is_empty() || region == "us-east-1" {
        return None;
    }
    Some(
        CreateBucketConfiguration::builder()
            .location_constraint(BucketLocationConstraint::from(region))
            .build(),
    )
}

/// The error for a bucket name that another account owns.
fn bucket_taken(bucket: &str) -> S3Error {
    S3Error::S3(format!(
        "S3 bucket {bucket:?} already exists and belongs to another account \
         (BucketAlreadyExists): choose another s3.bucket, or create the bucket \
         and grant these credentials access to it"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_bucket_is_created_in_the_configured_region() {
        for region in ["us-east-1", "", " "] {
            assert!(create_bucket_configuration(region).is_none(), "{region:?}");
        }
        for region in ["eu-central-1", "ap-southeast-2"] {
            let config = create_bucket_configuration(region).expect(region);
            assert_eq!(
                config
                    .location_constraint()
                    .map(BucketLocationConstraint::as_str),
                Some(region)
            );
        }
    }

    #[test]
    fn a_denied_delete_says_which_permission_is_missing() {
        let err = delete_denied("blobs/sha256/aa/bb/x").to_string();
        assert!(err.contains("blobs/sha256/aa/bb/x"), "{err}");
        assert!(err.contains("s3:DeleteObject"), "{err}");
    }

    #[test]
    fn a_bucket_another_account_owns_is_an_error_naming_it() {
        let err = bucket_taken("forge-blobs").to_string();
        assert!(err.contains("\"forge-blobs\""), "{err}");
        assert!(err.contains("another account"), "{err}");
    }

    /// A store that never talks to a network (the client is only built, not
    /// used) — enough to exercise the conditional-writes decision logic.
    fn store(mode: ConditionalWrites) -> BlobStore {
        BlobStore::new(S3Config {
            conditional_writes: mode,
            ..config("http://127.0.0.1:1")
        })
    }

    #[test]
    fn debug_never_shows_the_secret_key() {
        let shown = format!(
            "{:?}",
            S3Config {
                endpoint: "http://127.0.0.1:1".into(),
                region: "us-east-1".into(),
                bucket: "test".into(),
                credentials: S3Credentials::from_keys("ak", "sk"),
                force_path_style: true,
                multipart_threshold: 1,
                conditional_writes: ConditionalWrites::Off,
            }
        );
        assert!(shown.contains("access_key: \"ak\""), "{shown}");
        assert!(!shown.contains("\"sk\""), "{shown}");
    }

    #[test]
    fn conditional_writes_defaults_to_auto() {
        assert_eq!(ConditionalWrites::default(), ConditionalWrites::Auto);
    }

    #[test]
    fn mode_off_never_enables_conditional_puts() {
        let s = store(ConditionalWrites::Off);
        assert!(!s.conditional_put_enabled());
        // The latch is irrelevant in `off`.
        s.conditional_unsupported.store(true, Ordering::Relaxed);
        assert!(!s.conditional_put_enabled());
    }

    #[test]
    fn mode_on_always_enables_conditional_puts() {
        let s = store(ConditionalWrites::On);
        assert!(s.conditional_put_enabled());
        // Even a (spuriously) set latch never disables `on`.
        s.conditional_unsupported.store(true, Ordering::Relaxed);
        assert!(s.conditional_put_enabled());
    }

    #[test]
    fn mode_auto_disables_after_unsupported_latch() {
        let s = store(ConditionalWrites::Auto);
        assert!(s.conditional_put_enabled(), "auto tries conditional first");
        s.conditional_unsupported.store(true, Ordering::Relaxed);
        assert!(
            !s.conditional_put_enabled(),
            "auto falls back permanently once latched"
        );
    }

    #[test]
    fn unsupported_latch_is_shared_across_clones() {
        let original = store(ConditionalWrites::Auto);
        let clone = original.clone();
        clone.conditional_unsupported.store(true, Ordering::Relaxed);
        assert!(
            !original.conditional_put_enabled(),
            "a clone's 501 verdict must apply to every handle on the store"
        );
    }

    #[test]
    fn classifies_precondition_failed() {
        // XML error code path (what AWS/MinIO return on a dedup hit).
        assert_eq!(
            classify_conditional_put_error("ServiceError { code: \"PreconditionFailed\" }"),
            CondPutError::PreconditionFailed
        );
        // Raw-status fallbacks (unmodeled errors / empty bodies).
        assert_eq!(
            classify_conditional_put_error("... status: 412 ..."),
            CondPutError::PreconditionFailed
        );
        assert_eq!(
            classify_conditional_put_error("Response { status: StatusCode(412), .. }"),
            CondPutError::PreconditionFailed
        );
    }

    #[test]
    fn classifies_not_implemented() {
        // What a backend without conditional writes answers.
        assert_eq!(
            classify_conditional_put_error("ServiceError { code: \"NotImplemented\" }"),
            CondPutError::NotImplemented
        );
        assert_eq!(
            classify_conditional_put_error("... status: 501 ..."),
            CondPutError::NotImplemented
        );
        assert_eq!(
            classify_conditional_put_error("Response { status: StatusCode(501), .. }"),
            CondPutError::NotImplemented
        );
    }

    #[test]
    fn classifies_conditional_request_conflict() {
        assert_eq!(
            classify_conditional_put_error("ServiceError { code: \"ConditionalRequestConflict\" }"),
            CondPutError::Conflict
        );
        assert_eq!(
            classify_conditional_put_error("Response { status: StatusCode(409), .. }"),
            CondPutError::Conflict
        );
    }

    #[test]
    fn other_errors_stay_errors() {
        assert_eq!(
            classify_conditional_put_error("DispatchFailure { connection refused }"),
            CondPutError::Other
        );
        assert_eq!(
            classify_conditional_put_error("ServiceError { code: \"AccessDenied\", status: 403 }"),
            CondPutError::Other
        );
    }

    #[test]
    fn a_transfer_may_take_longer_the_larger_it_is() {
        let limits = TransferLimits::default();
        assert_eq!(limits.timeout(0), S3_READ_TIMEOUT);
        assert_eq!(
            limits.timeout(100 * 1024 * 1024),
            S3_READ_TIMEOUT + Duration::from_secs(400)
        );
    }

    #[test]
    fn a_threshold_above_what_one_put_may_store_is_capped() {
        let store = BlobStore::new(S3Config {
            multipart_threshold: u64::MAX,
            ..config("http://127.0.0.1:1")
        });
        assert_eq!(store.multipart_threshold, MAX_SINGLE_PUT);
    }

    fn config(endpoint: &str) -> S3Config {
        S3Config {
            endpoint: endpoint.into(),
            region: "us-east-1".into(),
            bucket: "test".into(),
            credentials: S3Credentials::from_keys("ak", "sk"),
            force_path_style: true,
            multipart_threshold: 1024 * 1024 * 1024,
            conditional_writes: ConditionalWrites::Auto,
        }
    }

    /// An S3 endpoint on slow storage: it stops reading a body after its
    /// first bytes for `stall`, and answers a request that stores an object
    /// `answer` after it has read all of it.
    #[derive(Default)]
    struct SlowS3 {
        stall: Duration,
        answer: Duration,
        stored: AtomicBool,
        /// The requests seen, by operation.
        seen: std::sync::Mutex<Vec<&'static str>>,
    }

    impl SlowS3 {
        async fn start(self) -> (Arc<Self>, String) {
            let fake = Arc::new(self);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let served = fake.clone();
            tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    let fake = served.clone();
                    // A client that gave up breaks the connection.
                    tokio::spawn(async move { fake.serve(socket).await.ok() });
                }
            });
            (fake, endpoint)
        }

        /// Read one request, answer it and close the connection.
        async fn serve(&self, socket: tokio::net::TcpStream) -> std::io::Result<()> {
            use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

            let mut socket = tokio::io::BufReader::new(socket);
            let mut request = String::new();
            socket.read_line(&mut request).await?;
            let mut length = 0;
            loop {
                let mut header = String::new();
                if socket.read_line(&mut header).await? <= 2 {
                    break;
                }
                let header = header.to_ascii_lowercase();
                if let Some(value) = header.strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
            }
            let operation = match request.split(' ').next().unwrap() {
                "HEAD" => "head",
                "PUT" if request.contains("partNumber=") => "part",
                "PUT" => "put",
                "POST" if request.contains("uploadId=") => "complete",
                "POST" => "create",
                _ => "abort",
            };
            self.seen.lock().unwrap().push(operation);

            if operation == "put" {
                tokio::time::sleep(self.stall).await;
            }
            tokio::io::copy(&mut (&mut socket).take(length), &mut tokio::io::sink()).await?;
            if matches!(operation, "put" | "complete") {
                tokio::time::sleep(self.answer).await;
                self.stored.store(true, Ordering::SeqCst);
            }

            let (status, body) = match operation {
                "head" if !self.stored.load(Ordering::SeqCst) => ("404 Not Found", ""),
                "create" => (
                    "200 OK",
                    "<InitiateMultipartUploadResult><UploadId>u</UploadId>\
                     </InitiateMultipartUploadResult>",
                ),
                "complete" => (
                    "200 OK",
                    "<CompleteMultipartUploadResult><Key>k</Key></CompleteMultipartUploadResult>",
                ),
                _ => ("200 OK", ""),
            };
            let length = body.len();
            let answer = format!(
                "HTTP/1.1 {status}\r\netag: \"e\"\r\ncontent-length: {length}\r\n\
                 connection: close\r\n\r\n{body}"
            );
            socket.write_all(answer.as_bytes()).await?;
            socket.shutdown().await
        }

        fn seen(&self) -> Vec<&'static str> {
            self.seen.lock().unwrap().clone()
        }
    }

    /// A file of `size` zeros.
    fn body(size: u64) -> tempfile::NamedTempFile {
        let file = tempfile::NamedTempFile::new().unwrap();
        file.as_file().set_len(size).unwrap();
        file
    }

    /// More than the socket buffers between client and backend take, so that
    /// a backend that stops reading stops the client.
    const LARGE: u64 = 64 * 1024 * 1024;

    /// A large body under the threshold goes up in one PUT, once a HEAD has
    /// not found it; stored, it is not sent again.
    #[tokio::test]
    async fn a_large_body_goes_up_in_one_put() {
        let (fake, endpoint) = SlowS3::default().start().await;
        let store = BlobStore::new(config(&endpoint));
        let file = body(HEAD_FIRST_SIZE);

        assert!(store.put_if_absent("k", file.path()).await.unwrap());
        assert_eq!(fake.seen(), ["head", "put"]);

        assert!(!store.put_if_absent("k", file.path()).await.unwrap());
        assert_eq!(fake.seen(), ["head", "put", "head"]);
    }

    /// A backend that stops reading for longer than the SDK's own 5 s (a busy
    /// network file system) gets the body once, not again from its start.
    #[tokio::test]
    async fn a_put_outlasts_a_pause_of_the_backend() {
        let (fake, endpoint) = SlowS3 {
            stall: Duration::from_secs(9),
            ..Default::default()
        }
        .start()
        .await;
        let store = BlobStore::new(config(&endpoint));

        assert!(store.put_if_absent("k", body(LARGE).path()).await.unwrap());
        assert_eq!(fake.seen(), ["head", "put"]);
    }

    /// A backend that never reads on is given up on all the same.
    #[tokio::test]
    async fn a_put_to_a_backend_that_stopped_reading_fails() {
        let (_fake, endpoint) = SlowS3 {
            stall: Duration::from_secs(3600),
            ..Default::default()
        }
        .start()
        .await;
        let mut store = BlobStore::new(config(&endpoint));
        store.limits.stall = Duration::from_millis(100);

        let file = body(LARGE);
        tokio::time::timeout(
            Duration::from_secs(60),
            store.put_if_absent("k", file.path()),
        )
        .await
        .expect("the stalled put is given up")
        .expect_err("the body was never read");
    }

    /// A PUT, and the complete of a multipart upload, are waited for past the
    /// fixed timeout when their size allows it, and are not sent again.
    #[tokio::test]
    async fn a_large_object_may_take_longer_to_store() {
        let size = HEAD_FIRST_SIZE;
        for (multipart_threshold, requests) in [
            (MAX_SINGLE_PUT, &["head", "put"][..]),
            (size, &["head", "create", "part", "complete", "head"][..]),
        ] {
            let (fake, endpoint) = SlowS3 {
                answer: Duration::from_secs(2),
                ..Default::default()
            }
            .start()
            .await;
            let mut store = BlobStore::new(S3Config {
                multipart_threshold,
                ..config(&endpoint)
            });
            store.limits.answer = Duration::from_secs(1);
            store.limits.min_rate = size / 10;

            assert!(store.put_if_absent("k", body(size).path()).await.unwrap());
            assert_eq!(fake.seen(), requests);
        }
    }

    /// An error that names its cause, like hyper's and hyper-util's.
    #[derive(Debug)]
    struct Caused(&'static str, Box<dyn std::error::Error + Send + Sync>);

    impl std::fmt::Display for Caused {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }

    impl std::error::Error for Caused {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&*self.1)
        }
    }

    /// A conditional PUT that failed at dispatch with `connector`.
    fn dispatch_failure(
        connector: aws_sdk_s3::error::ConnectorError,
    ) -> SdkError<aws_sdk_s3::operation::put_object::PutObjectError, HttpResponse> {
        SdkError::dispatch_failure(connector)
    }

    /// The I/O error `kind` as the SDK's hyper client reports it:
    /// `ConnectorError { kind: Io, source: hyper_util::…::Error(SendRequest,
    /// hyper::Error(BodyWrite, Os { kind, .. })) }`.
    fn hyper_io_failure(kind: std::io::ErrorKind) -> aws_sdk_s3::error::ConnectorError {
        aws_sdk_s3::error::ConnectorError::io(Box::new(Caused(
            "client error (SendRequest)",
            Box::new(Caused(
                "error writing a body to connection",
                Box::new(std::io::Error::from(kind)),
            )),
        )))
    }

    #[test]
    fn a_connection_broken_while_sending_is_lost() {
        use std::io::ErrorKind;
        // `BrokenPipe` is what CI's raw-e2e hit, when versitygw answered the
        // conditional PUT with 412 before it read the body.
        for kind in [
            ErrorKind::BrokenPipe,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
        ] {
            assert!(
                connection_lost(&dispatch_failure(hyper_io_failure(kind))),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn a_connection_never_made_is_not_lost() {
        use aws_sdk_s3::error::ConnectorError;
        use std::io::ErrorKind;
        // S3 down: the put stays an error, as before.
        assert!(!connection_lost(&dispatch_failure(hyper_io_failure(
            ErrorKind::ConnectionRefused
        ))));
        assert!(!connection_lost(&dispatch_failure(
            ConnectorError::timeout(Box::new(std::io::Error::from(ErrorKind::TimedOut)))
        )));
        // Only what the SDK classifies as I/O counts.
        assert!(!connection_lost(&dispatch_failure(ConnectorError::other(
            Box::new(std::io::Error::from(ErrorKind::BrokenPipe)),
            None
        ))));
        // An answer is never a lost connection, whatever its status.
        let answered: SdkError<aws_sdk_s3::operation::put_object::PutObjectError, HttpResponse> =
            SdkError::service_error(
                aws_sdk_s3::operation::put_object::PutObjectError::generic(
                    aws_sdk_s3::error::ErrorMetadata::builder()
                        .code("PreconditionFailed")
                        .build(),
                ),
                HttpResponse::new(
                    412.try_into().unwrap(),
                    aws_sdk_s3::primitives::SdkBody::empty(),
                ),
            );
        assert!(!connection_lost(&answered));
    }
}
