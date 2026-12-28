//! Proxy-repository read operations.
//!
//! A proxy repository mirrors the upstream named by `repository.remote_url`.
//! What the upstream speaks is its format's business: the format's upstream
//! protocol ([`Format::upstream`], a format's
//! [`forge_format_api::FormatSpec::upstream`]) says which documents to fetch
//! for an operation and reads them; this module performs every request,
//! content-addresses package bytes through the [`Cas`], and records a
//! `proxy_cached_version` row so future reads are served locally. Everything
//! below is the host's, whatever the format.
//!
//! ## Hard invariants enforced here
//! * **Outbound scheme guard** — upstream URLs are validated to be http/https
//!   at config time ([`crate::net::ssrf::validate_url`]). Private/loopback
//!   upstreams are permitted (admin-only config).
//! * **Bounded upstream I/O** — every request goes through the shared
//!   [`UpstreamHttp`] client: connect / idle-read / total deadlines, size caps
//!   enforced while streaming, metadata spooled (memory → temp file) and
//!   `.nupkg` bodies streamed straight into a CAS temp file. Nothing is ever
//!   buffered whole in memory.
//! * **Credentials on every upstream request** — the configured Basic
//!   credentials are sent with the service index, version listing, `.nuspec`
//!   and `.nupkg` requests, but only to the `remote_url` host
//!   ([`crate::net::upstream`] credential scoping).
//! * **Requests only where the upstream points** — a request the format asks
//!   for, and the package URL it answers with, is sent only to the origin of
//!   `remote_url` or to an origin an absolute URL names in a document fetched
//!   from the upstream for the same conversation, or while resolving its
//!   index ([`crate::net::origins`]). Anything else is not sent: a format
//!   may be code from elsewhere, and must not turn the proxy into a way to
//!   read the services around Forge (#233).
//! * **NO advisory locks, no DB transaction across network I/O** — first-time
//!   fetch singleflight is a plain row lock:
//!   [`proxy_dao::insert_unconfirmed_cached_version`] (INSERT … ON CONFLICT DO NOTHING) to
//!   guarantee a row exists, then [`proxy_dao::lock_or_insert_cached_version`]
//!   (SELECT … FOR UPDATE). The lock is held only for the short state-decision
//!   and finalize transactions; it is **released before** the upstream HTTP
//!   fetch and the CAS/S3 PUT, so the reconciler may prune a
//!   still-unconfirmed row meanwhile; the next lock then creates it again.
//!   Within one instance, concurrent first-time fetches of the same version
//!   are serialized by an in-process
//!   gate ([`inflight_gate`]): the first caller fetches, the others wait and
//!   then find `downloaded` set, so N simultaneous restores cost one upstream
//!   download and one temp file. Across instances the singleflight is
//!   best-effort (at most one fetch per instance): the CAS is
//!   content-addressed and the finalize tx re-checks `downloaded`, so
//!   concurrent fetches converge on identical state. The
//!   upstream-index refresh likewise never holds a lock over the fetch; the
//!   per-instance cache coalesces concurrent refreshes.
//! * **Package delay** — a version discovered from upstream is recorded with
//!   `first_seen_at = now()` but is **not** served until
//!   `now − first_seen_at ≥` its package's delay: `package_delay_seconds`,
//!   or the first of the repository's `package_delay_overrides` that matches
//!   the package ([`crate::repo::delay`]). Inside the window it is
//!   omitted from enumeration/registration/search and direct download 404s,
//!   unless an administrator released that version early
//!   (`package_delay_release`), which serves it at once. A
//!   delay-gated 404 is **never** written to the not-found negative cache.
//!   The delay quarantines new releases: when a listing refresh finds
//!   versions inside it, `first_seen_at` is moved back to the upstream
//!   registration's publish time of each listed version (a plausible one; see
//!   `date_delay_from_upstream`), so a release published long ago is served
//!   at its first sighting.
//! * **Negative cache** — a genuine upstream 404 sets `not_found = true` +
//!   `not_found_at = now()`, honored for `not_found_ttl_seconds` — by direct
//!   downloads *and* listings; an expired marker hides nothing, not even
//!   through the listing cached for the metadata TTL. An upstream version
//!   listing that contains the version clears its marker.
//! * **Upstream confirmation** — the download singleflight creates its row for
//!   whatever version a client asks for, so such a row starts *unconfirmed*
//!   and is never enumerated (flat index, registration, search) until an
//!   upstream listing contains the version or a download of it succeeds. A
//!   request for a version that does not exist yet, or a fetch that fails with
//!   a 5xx / timeout, therefore never creates a phantom version, and the first
//!   confirmation restarts `first_seen_at` so a row planted early cannot
//!   shorten the package delay.
//! * **Self-healing cache** — a row marked `downloaded` whose local
//!   component/asset is gone (e.g. deleted by retention) is reset and fetched
//!   again on the next pull; `first_seen_at` is kept.
//! * **Verified upstream bytes** — a proxied `.nupkg` and an upstream `.nuspec`
//!   are served or cached only when their manifest names the requested id and
//!   version. A package rejected for its content (unparseable, mis-identified,
//!   oversized) is remembered for `not_found_ttl_seconds`, so client retries do
//!   not re-download it each time.
//! * **Upstream registration** — the registration of versions not downloaded
//!   yet takes `listed`, `published` and the dependency groups from the
//!   upstream registration (inline leaves, plus a bounded number of
//!   newest-first pages), cached for the metadata TTL; without one it degrades
//!   to the flat-container view (listed, no dependencies).
//! * **Metadata TTL** — the upstream service index *and* each package's
//!   version listing are re-fetched at most once per `metadata_ttl_seconds`.
//! * **Stored upstream documents** — every document a format fetches (a
//!   packument, a registration page, a version listing) is kept for every
//!   instance and across restarts: its bytes content-addressed in the
//!   [`Cas`], and in `proxy_document` per repository, URL and `Accept`, when
//!   the upstream last sent or confirmed it and its validators (`ETag`,
//!   `Last-Modified`). Within the metadata TTL (a day for an immutable
//!   document) the stored copy is served without asking the upstream; past
//!   it, the upstream is asked conditionally, and a `304 Not Modified`
//!   restarts the TTL without a download. Each instance keeps a document it
//!   read in its local cache in front, for what is left of its TTL. Postgres
//!   and the CAS are trusted (Redis is not, and holds none of it). A search's
//!   pages and an import's walk are not stored. A stored document nobody read
//!   for a week is removed by the reconciler.
//! * **Repointing** — the service index, version listings, manifests and
//!   registrations cached from the upstream are tied to the `remote_url` they
//!   came from: once it changes, nothing more is requested from the previous
//!   upstream, and a failing new one is an error, never a fallback to the
//!   previous upstream's index; its stored documents are deleted with the
//!   repoint, and one fetched from the previous upstream meanwhile is never
//!   used. Packages already downloaded stay cached.
//! * **Invalidation** — an administrator makes a proxy ask its upstream again
//!   (`POST /admin/repositories/{name}/proxy-cache/invalidate`): the
//!   not-found markers of one package, or of all, are removed and
//!   `updated_at` is bumped, which drops every cached listing, document and
//!   verdict on every instance ([`ProxyRepo::upstream_scope`]), and the
//!   stored upstream documents are deleted; invalidating the whole
//!   repository also makes the upstream index due for a refresh. Downloaded
//!   packages and the package-delay clock are kept. Any other edit of the
//!   repository bumps `updated_at` too: its stored documents are then
//!   revalidated before they are served again.
//! * **Search** — forwarded to the upstream's `SearchQueryService` (cached
//!   for the metadata TTL), so packages nobody has restored yet are found.
//!   The caller's package filter, live not-found markers and the package
//!   delay apply to the upstream's hits; when the upstream has no search
//!   service or its search fails, the locally cached packages are searched.
//! * **Offline** — `repository.online == false` serves only already-cached data;
//!   no upstream requests are made, not even to revalidate a stored
//!   document (a conversation that reaches one serves it whatever its age).
//! * **Cached only** — the web UI's package page reads a proxy as it is
//!   offline ([`ProxyRepo::cached_only`]), and its upstream metadata and
//!   manifests from the stored documents alone: no upstream request on the
//!   page, and nothing discovered by looking. Each upstream listing records
//!   when it was answered (`proxy_package_listing`), which the page shows
//!   and refreshes by, off the request.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Cursor;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use forge_cache::Cache;
use forge_crypto::ExposeSecret;
use forge_db::asset_dao::{self, NewAsset};
use forge_db::component_dao::{self, NewComponent};
use forge_db::model::Repository;
use forge_db::proxy_dao;
use forge_db::proxy_document_dao::{self, NewProxyDocument, ProxyDocument};
use forge_db::{blob_dao, repository_dao};
use forge_storage::{BlobRef, Cas, CasError};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use forge_format_api as api;
use forge_telemetry::proxy::{DocumentSource, Kind as LookupKind, Lookup, Outcome};
use tracing::Instrument;

use crate::authz::PackageFilter;
use crate::format::Format;
use crate::net::budget::Held;
use crate::net::origins::{named_origins, UpstreamOrigins};
use crate::net::redact::UrlRedactor;
use crate::net::upstream::{
    status_is_unavailable, Origin, RequestClass, Revalidated, UpstreamAuth, UpstreamError,
    UpstreamHttp, Validators,
};
use crate::repo::delay::{AppliedDelay, PackageDelay, PackageGate};
use crate::repo::downloads::DownloadTally;
use crate::repo::hosted::BlobFetch;
use crate::repo::{
    NupkgLocation, RegistrationEntry, RepoError, RepoReadOps, SearchHit, SearchParams, SearchQuery,
    SearchResult, SharedRepoError, VersionEntry,
};

/// Cache namespace for resolved upstream indexes ([`api::UpstreamOp::Index`]),
/// keyed by `"{scope}"`. In this and the namespaces below, `scope` is
/// `"{repo}/{repo_id}/{remote_url digest}/{updated_at}"`, so nothing cached
/// from a previous upstream, or before a repoint, is used once a proxy is
/// repointed, and an administrator's cache invalidation (which bumps
/// `updated_at`) drops all of it on every instance.
pub const NS_UPSTREAM_INDEX: &str = "proxy_index";
/// Cache namespace marking a package's upstream version listing as fresh,
/// keyed by `"{scope}/{lower_id}"`.
pub const NS_UPSTREAM_VERSIONS: &str = "proxy_versions";
/// Cache namespace for the documents the format's upstream protocol fetched
/// ([`api::Fetch`]), keyed by `"{scope}/{url}"`, for as long as its
/// [`api::Freshness`] says: the in-process copy, in front of the one stored
/// for every instance (`proxy_document`).
pub const NS_UPSTREAM_FETCH: &str = "proxy_fetch";
/// Cache namespace marking a proxy whose upstream search failed, keyed by
/// `"{scope}"`; see [`UPSTREAM_SEARCH_BACKOFF`].
pub const NS_UPSTREAM_SEARCH_FAILED: &str = "proxy_search_failed";
/// Cache namespace remembering why an upstream package was rejected for its
/// content, keyed by `"{scope}/{lower_id}/{version}"`.
pub const NS_UPSTREAM_REJECTED: &str = "proxy_rejected";
/// Cache namespace marking a proxy whose upstream version listing failed,
/// keyed by `"{scope}"`; see [`UPSTREAM_LISTING_BACKOFF`].
pub const NS_UPSTREAM_LISTING_FAILED: &str = "proxy_listing_failed";

/// The earliest upstream creation time the package delay trusts
/// (2010-01-01, before any NuGet feed): nuget.org reports unlisted versions as
/// published in 1900.
fn min_trusted_publish_time() -> DateTime<Utc> {
    DateTime::from_timestamp(1_262_304_000, 0).expect("valid timestamp")
}

/// After an upstream search fails, the proxy searches only its cache for this
/// long, so an upstream that times out does not hold every search for the
/// whole metadata timeout.
const UPSTREAM_SEARCH_BACKOFF: std::time::Duration = std::time::Duration::from_secs(60);
/// After an upstream version listing fails, the proxy answers listings of
/// the ids it has cached versions of from its cache, without asking the
/// upstream, for this long: an upstream that times out does not hold every
/// listing for the whole connect or metadata timeout before the cache
/// answers. Ids without cached versions still ask it.
const UPSTREAM_LISTING_BACKOFF: std::time::Duration = std::time::Duration::from_secs(60);
/// Cache namespace marking one package whose version listing the upstream
/// failed to answer, keyed as [`NS_UPSTREAM_VERSIONS`], for
/// [`UPSTREAM_LISTING_BACKOFF`]; see [`ProxyRepo::listing_failed`].
const NS_PACKAGE_LISTING_FAILED: &str = "proxy_package_listing_failed";
/// Default metadata TTL when a proxy leaves `metadata_ttl_seconds` unset.
pub const DEFAULT_METADATA_TTL_SECONDS: i64 = 600;
/// Default negative-cache TTL when a proxy leaves `not_found_ttl_seconds` unset.
pub const DEFAULT_NOT_FOUND_TTL_SECONDS: i64 = 600;
/// How long a document the upstream publishes once and never changes
/// ([`api::Freshness::Immutable`]: a version's manifest, a catalog entry) is
/// reused.
const IMMUTABLE_FETCH_TTL: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);
/// How long a stored upstream document nobody reads is kept
/// (`proxy_document.used_at`): the reconciler removes it after a week.
pub const UNUSED_DOCUMENT_SECONDS: i64 = 7 * 24 * 60 * 60;
/// The outbox grace a blob a stored document no longer names waits out
/// before it is deleted, unless [`ProxyRepo::with_delete_grace`] says
/// otherwise (`outbox.grace_seconds`' default).
const DEFAULT_DELETE_GRACE_SECONDS: i64 = 3600;
/// Rounds of one upstream conversation ([`ProxyRepo::converse`]).
const MAX_UPSTREAM_ROUNDS: usize = 4;
/// Fetches of one upstream conversation, all rounds together.
const MAX_UPSTREAM_FETCHES: usize = 256;
/// The bytes of the documents one upstream conversation keeps, all rounds
/// together, in documents of `proxy.max_metadata_bytes` (its bound on one
/// document): its fetches are bounded in number, but at that size each, 256
/// of them would hold gigabytes.
const CONVERSATION_BUDGET_DOCUMENTS: u64 = 4;
/// Concurrent fetches of one round.
const FETCH_CONCURRENCY: usize = 4;

/// The `proxy_upstream_index.resources` JSON: the index the format resolved
/// ([`api::UpstreamOp::Index`], a JSON object), the `remote_url` it was
/// resolved from, and the origins the documents fetched to resolve it named.
/// A row that came from another URL (the proxy has been repointed since), or
/// that predates `remote_url`, is never used.
///
/// The host's fields sit beside the format's keys, which may not use their
/// names ([`Self::HOST_KEYS`]): a format must not be able to write the
/// origins its later requests may reach.
#[derive(Clone, Serialize, Deserialize)]
struct PersistedIndex {
    remote_url: String,
    /// The origins the documents fetched while resolving the index named
    /// ([`named_origins`]): every later conversation may reach them
    /// (NuGet's resources on other hosts). `None` in a row written before
    /// they were recorded: it is resolved again at its next use, and serves
    /// meanwhile (offline, or while the upstream fails) with the
    /// `remote_url`'s origin alone, never with origins read from the
    /// format's index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    named_origins: Option<BTreeSet<Origin>>,
    #[serde(flatten)]
    index: serde_json::Map<String, JsonValue>,
}

impl PersistedIndex {
    /// The keys the host keeps beside the format's index.
    const HOST_KEYS: [&'static str; 2] = ["remote_url", "named_origins"];

    /// The index as the format reads it ([`api::Remote::index`]).
    fn index(&self) -> String {
        JsonValue::Object(self.index.clone()).to_string()
    }
}

/// A fetched document as cached: a body (base64 in the cache's JSON, so
/// that stays compact) with the origins its URLs name
/// ([`named_origins`], read once per fetch rather than once per
/// conversation: a Helm index is read by every operation), a 404, or a
/// document larger than `proxy.max_metadata_bytes` (not downloaded again
/// for as long as it would have been reused).
///
/// The body is written into the cache's JSON as base64 and read back from
/// it without a copy in between ([`base64_body`]): beside a document being
/// read there is its encoding in the cache, 4/3 of its size, and nothing
/// else of its size.
#[derive(Clone, Serialize, Deserialize)]
enum CachedFetch {
    Found {
        #[serde(with = "base64_body")]
        body: Vec<u8>,
        named: Vec<Origin>,
    },
    NotFound,
    TooLarge {
        reason: String,
    },
}

/// A [`CachedFetch`]'s JSON read for the size of its body alone, which
/// nothing is allocated for: what a document read from the cache takes of
/// its conversation's budget is known before it is decoded
/// ([`ConversationBudget::reserve`]). The shape is `CachedFetch`'s.
#[derive(Deserialize)]
enum CachedFetchSize {
    Found {
        body: base64_body::DecodedLen,
        #[serde(rename = "named")]
        _named: serde::de::IgnoredAny,
    },
    NotFound,
    TooLarge {
        #[serde(rename = "reason")]
        _reason: serde::de::IgnoredAny,
    },
}

/// A document's bytes as a base64 string, encoded straight into the
/// serializer's output and decoded straight from its input.
mod base64_body {
    use base64::display::Base64Display;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use serde::de::{Error, Visitor};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&Base64Display::new(bytes, &STANDARD))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        struct Body;
        impl Visitor<'_> for Body {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a base64 string")
            }
            fn visit_str<E: Error>(self, encoded: &str) -> Result<Vec<u8>, E> {
                STANDARD.decode(encoded).map_err(E::custom)
            }
        }
        deserializer.deserialize_str(Body)
    }

    /// The bytes a base64 string decodes to, counted without decoding it.
    pub struct DecodedLen(pub u64);

    impl<'de> Deserialize<'de> for DecodedLen {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct Len;
            impl Visitor<'_> for Len {
                type Value = DecodedLen;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a base64 string")
                }
                fn visit_str<E: Error>(self, encoded: &str) -> Result<DecodedLen, E> {
                    let padding = encoded.bytes().rev().take_while(|b| *b == b'=').count();
                    let len = (encoded.len() / 4 * 3).saturating_sub(padding);
                    Ok(DecodedLen(len as u64))
                }
            }
            deserializer.deserialize_str(Len)
        }
    }
}

/// The bytes one upstream conversation ([`ProxyRepo::converse`]) may have in
/// memory as documents: [`CONVERSATION_BUDGET_DOCUMENTS`] ×
/// `proxy.max_metadata_bytes`, for the documents it keeps for its format and
/// the ones its fetches are reading, together.
///
/// A fetch [reserves](Self::reserve) its document's bytes as soon as it
/// knows how many they are, and before it has them in memory: the upstream's
/// answer is on disk then (past `proxy.spool_memory_bytes`), the stored copy
/// is a row's `size`, the cached copy is the cache's own. A document that
/// does not fit is so never read into memory, where counting it once it was
/// read let every fetch of a round hold its document, and the copies made
/// to cache it, beside a budget already spent (#601).
///
/// Nothing waits here for bytes of this budget: a reservation is had at
/// once or the fetch fails ([`Self::over`]), so a conversation never holds
/// a part of it while it waits for the rest. Bytes come back only when a
/// fetch fails after it reserved, or lets its document go
/// ([`ProxyRepo::fetch_held`]).
///
/// Beside the document itself, reading one takes its encoding for the local
/// cache, 4/3 of its size, until it is cached. A conversation encodes at
/// most `proxy.max_metadata_bytes` of documents at a time
/// ([`Reserved::work`]): a second large document waits for the first to be
/// cached, with its bytes reserved but not read. Whoever encodes waits for
/// nothing of the conversation's, so that wait ends.
#[derive(Clone)]
struct ConversationBudget(Arc<ConversationBudgetInner>);

struct ConversationBudgetInner {
    /// The budget, in bytes.
    bytes: u64,
    /// The bytes reserved: of the documents kept, and of those being read.
    reserved: AtomicU64,
    /// A reservation failed: the conversation sends no further fetch.
    exhausted: AtomicBool,
    /// The documents being encoded for the cache, in [`ENCODING_UNIT_BYTES`].
    encoding: Arc<tokio::sync::Semaphore>,
    /// The permits `encoding` has.
    encoding_units: u32,
    /// The format and the repository of the conversation, for the log.
    format: String,
    repo: String,
    /// How the log shows the documents' URLs.
    urls: UrlRedactor,
}

/// The bytes one permit of [`ConversationBudgetInner::encoding`] stands for.
const ENCODING_UNIT_BYTES: u64 = 1024;

impl ConversationBudget {
    /// The budget of a conversation whose documents are at most
    /// `max_document_bytes` each.
    fn new(max_document_bytes: u64, format: &str, repo: &str, urls: UrlRedactor) -> Self {
        let max = u32::try_from(tokio::sync::Semaphore::MAX_PERMITS).unwrap_or(u32::MAX);
        let encoding_units = u32::try_from(max_document_bytes.div_ceil(ENCODING_UNIT_BYTES))
            .unwrap_or(u32::MAX)
            .clamp(1, max);
        ConversationBudget(Arc::new(ConversationBudgetInner {
            bytes: max_document_bytes.saturating_mul(CONVERSATION_BUDGET_DOCUMENTS),
            reserved: AtomicU64::new(0),
            exhausted: AtomicBool::new(false),
            encoding: Arc::new(tokio::sync::Semaphore::new(encoding_units as usize)),
            encoding_units,
            format: format.to_string(),
            repo: repo.to_string(),
            urls,
        }))
    }

    /// The bytes not reserved now: no document larger than this can be
    /// reserved, so a download stops there.
    fn left(&self) -> u64 {
        self.0
            .bytes
            .saturating_sub(self.0.reserved.load(Ordering::Relaxed))
    }

    /// Whether a fetch found the budget spent: the conversation's later
    /// fetches are not sent.
    fn exhausted(&self) -> bool {
        self.0.exhausted.load(Ordering::Relaxed)
    }

    /// Whether `failure` is this conversation's own running out of budget.
    fn is_over(&self, failure: &FetchFailure) -> bool {
        failure.over == Some(Arc::as_ptr(&self.0) as usize)
    }

    /// Reserve the `bytes` of the document at `url`, which the caller is
    /// about to read into memory, or fail as [`Self::over`] does.
    fn reserve(&self, url: &str, bytes: u64) -> Result<Reserved, FetchFailure> {
        let fits = self
            .0
            .reserved
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |reserved| {
                reserved
                    .checked_add(bytes)
                    .filter(|total| *total <= self.0.bytes)
            })
            .is_ok();
        if !fits {
            return Err(self.over(url));
        }
        Ok(Reserved {
            budget: self.clone(),
            bytes,
            work: None,
        })
    }

    /// [`Self::reserve`], for a document that will be encoded for the local
    /// cache: once the bytes are reserved, wait for the conversation's other
    /// fetches to have encoded theirs ([`Reserved::work`]).
    async fn reserve_to_encode(&self, url: &str, bytes: u64) -> Result<Reserved, FetchFailure> {
        let mut reserved = self.reserve(url, bytes)?;
        let units = u32::try_from(bytes.div_ceil(ENCODING_UNIT_BYTES))
            .unwrap_or(u32::MAX)
            .clamp(1, self.0.encoding_units);
        reserved.work = self.0.encoding.clone().acquire_many_owned(units).await.ok();
        Ok(reserved)
    }

    /// The failure of a fetch whose document does not fit: it is not read,
    /// and the format is told so. The conversation's later fetches are not
    /// sent.
    fn over(&self, url: &str) -> FetchFailure {
        if !self.0.exhausted.swap(true, Ordering::Relaxed) {
            tracing::warn!(format = %self.0.format, repo = %self.0.repo, url = %self.0.urls.url(url), budget = self.0.bytes, "an upstream conversation's documents exceed its byte budget; the rest are not read");
        }
        FetchFailure {
            reason: Self::over_reason(url, self.0.bytes),
            trouble: Trouble::None,
            over: Some(Arc::as_ptr(&self.0) as usize),
        }
    }

    /// What the format is told of a fetch past the budget.
    fn over_reason(url: &str, budget: u64) -> String {
        format!(
            "{url}: not read, the documents fetched for this operation would exceed \
             {budget} bytes ({CONVERSATION_BUDGET_DOCUMENTS} x proxy.max_metadata_bytes)"
        )
    }
}

/// A document's bytes in its conversation's budget
/// ([`ConversationBudget::reserve`]), given back when dropped: the
/// conversation holds them for as long as it holds the document.
struct Reserved {
    budget: ConversationBudget,
    bytes: u64,
    /// The conversation's leave to encode the document for the local cache,
    /// held from before it is read into memory until it is cached and
    /// decoded ([`Self::read`]).
    work: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl Reserved {
    /// The document is read: it is `bytes` long, and encoded nowhere but in
    /// the cache.
    fn read(mut self, bytes: u64) -> Self {
        self.work = None;
        let reserved = &self.budget.0.reserved;
        if bytes > self.bytes {
            reserved.fetch_add(bytes - self.bytes, Ordering::Relaxed);
        } else {
            reserved.fetch_sub(self.bytes - bytes, Ordering::Relaxed);
        }
        self.bytes = bytes;
        self
    }
}

impl Drop for Reserved {
    fn drop(&mut self) {
        self.budget
            .0
            .reserved
            .fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

/// How often a fetch asks again for a document another conversation, which
/// was reading it for both, had no budget left for
/// ([`ProxyRepo::fetch`]).
const FETCH_ATTEMPTS: usize = 3;

/// What a conversation holds for a document it keeps: its bytes in the
/// conversation's own budget, and in the instance's.
type Kept = (Reserved, Held);

/// A document read through its stored copy ([`ProxyRepo::fetch_stored`]):
/// as cached, how long the local cache may keep it, and its bytes in the
/// conversation's budget when it is one.
type Stored = (CachedFetch, std::time::Duration, Option<Reserved>);

/// What the upstream answered one GET of a document ([`ProxyRepo::request`]).
enum Answer {
    /// The document, with the origins it names, its validators, and its
    /// bytes in the conversation's budget.
    Sent {
        bytes: Vec<u8>,
        named: Vec<Origin>,
        validators: Validators,
        reserved: Reserved,
    },
    /// `304 Not Modified`, with the validators the answer carried.
    NotModified(Validators),
    /// A 404.
    NotFound,
    /// A document larger than `proxy.max_metadata_bytes`, and why.
    TooLarge(String),
}

/// The outcome of a proxy lookup that failed with `e`: the upstream's fault
/// when the error says so or the path marked it, else Forge's.
fn error_outcome(e: &RepoError, marked: Option<Outcome>) -> Outcome {
    match e {
        RepoError::Upstream(_) | RepoError::BadUpstream(_) => Outcome::UpstreamError,
        _ if marked == Some(Outcome::UpstreamError) => Outcome::UpstreamError,
        _ => Outcome::Error,
    }
}

/// Map an upstream transport/size/parse failure onto the read-path error:
/// an unavailable upstream ([`UpstreamError::is_unavailable`]) is
/// [`RepoError::Upstream`], a refusing one ([`UpstreamError::is_refusal`])
/// [`RepoError::BadUpstream`], any other failure the proxy's own.
fn upstream_err(e: UpstreamError) -> RepoError {
    match Trouble::of(&e) {
        Trouble::Unavailable | Trouble::RateLimited => RepoError::Upstream(e.to_string()),
        Trouble::Refused => RepoError::BadUpstream(e.to_string()),
        Trouble::None => RepoError::Storage(e.to_string()),
    }
}

/// Why a fetch of [`ProxyRepo::fetch`] failed: the reason the format is told,
/// and what it says about the upstream ([`Trouble`]).
#[derive(Clone)]
struct FetchFailure {
    reason: String,
    trouble: Trouble,
    /// The conversation whose budget the document did not fit
    /// ([`ConversationBudget::over`]): the failure is that conversation's
    /// alone, and another one reading the same document along with it asks
    /// again.
    over: Option<usize>,
}

impl FetchFailure {
    /// A failure of the proxy itself, not of the upstream.
    fn local(reason: String) -> Self {
        Self {
            reason,
            trouble: Trouble::None,
            over: None,
        }
    }
}

/// What a failed fetch says about the upstream, worst last.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Trouble {
    /// Nothing: the fetch went well, or failed on this side.
    #[default]
    None,
    /// It refused the proxy (a 401, a 403): [`RepoError::BadUpstream`].
    Refused,
    /// It rate-limited this request (a 429).
    RateLimited,
    /// It cannot serve now: [`RepoError::Upstream`].
    Unavailable,
}

impl Trouble {
    fn of(e: &UpstreamError) -> Self {
        if matches!(e, UpstreamError::Status { status, .. } if *status == reqwest::StatusCode::TOO_MANY_REQUESTS)
        {
            Trouble::RateLimited
        } else if e.is_unavailable() {
            Trouble::Unavailable
        } else if e.is_refusal() {
            Trouble::Refused
        } else {
            Trouble::None
        }
    }
}

/// Decrypted upstream Basic credentials, held only for one request.
pub struct Credentials {
    origin: Option<Origin>,
    username: String,
    password: forge_crypto::PlaintextSecret,
    bearer: bool,
}

impl Credentials {
    /// Basic credentials sent only to the origin of `url` (and to a token
    /// service that origin's challenge names, see [`Self::auth_for`]).
    pub fn for_url(url: &str, username: String, password: forge_crypto::PlaintextSecret) -> Self {
        Credentials {
            origin: Origin::of(url),
            username,
            password,
            bearer: false,
        }
    }

    /// Send the password as an `Authorization: Bearer` token when there is
    /// no username and `enabled` (a format whose upstreams take tokens so:
    /// npm's `_authToken`).
    pub fn bearer_without_username(mut self, enabled: bool) -> Self {
        self.bearer = enabled && self.username.is_empty();
        self
    }

    /// The credentials, scoped to the origin of the `remote_url` they were
    /// stored for.
    pub fn auth(&self) -> UpstreamAuth<'_> {
        UpstreamAuth {
            origin: self.origin.clone(),
            username: &self.username,
            password: self.password.expose_secret(),
            bearer: self.bearer,
        }
    }

    /// The credentials scoped to `origin` instead: a registry's token service
    /// named by the upstream's own authentication challenge (Docker Hub's
    /// `auth.docker.io` for `registry-1.docker.io`).
    pub fn auth_for(&self, origin: Origin) -> UpstreamAuth<'_> {
        UpstreamAuth {
            origin: Some(origin),
            username: &self.username,
            password: self.password.expose_secret(),
            bearer: self.bearer,
        }
    }
}

/// Resolve the upstream password for the outbound Basic header — the
/// **single sanctioned decrypt site** of the proxy credential,
/// shared by every format's proxy: the sealed password decrypts through
/// `forge_db::secret_dao` (re-reading the row so the AAD binds to fresh data,
/// its `remote_url` origin included). Returns the password with the
/// `remote_url` it belongs to.
async fn upstream_password(
    pool: &PgPool,
    envelope: &forge_crypto::service::EnvelopeService,
    repo: &Repository,
) -> Result<Option<(forge_crypto::PlaintextSecret, Option<String>)>, RepoError> {
    if repo.upstream_password_enc.is_none() {
        return Ok(None);
    }
    forge_db::secret_dao::get_upstream_credential(pool, envelope, repo.id)
        .await
        .map(|found| found.map(|p| (p.secret, p.remote_url)))
        .map_err(|e| RepoError::Storage(format!("decrypt upstream password: {e}")))
}

/// The Basic credentials for `repo`'s upstream, if both a username and a
/// password are configured. They are attached only to the origin of the
/// `remote_url` the password was read (and, encrypted, bound) with, which
/// may be newer than the cached `repo` row.
pub async fn upstream_credentials(
    pool: &PgPool,
    envelope: &forge_crypto::service::EnvelopeService,
    repo: &Repository,
) -> Result<Option<Credentials>, RepoError> {
    let Some(username) = repo.upstream_username.clone() else {
        return Ok(None);
    };
    let Some((password, remote_url)) = upstream_password(pool, envelope, repo).await? else {
        return Ok(None);
    };
    Ok(Some(Credentials {
        origin: remote_url.as_deref().and_then(Origin::of),
        username,
        password,
        bearer: false,
    }))
}

/// The credentials a proxy sends its upstream: Basic with a username
/// ([`upstream_credentials`]), or, for a format whose upstreams take tokens
/// so (`bearer_token`, [`Format::upstream_bearer_token`]), a password stored
/// without one as a Bearer token.
pub async fn upstream_auth(
    pool: &PgPool,
    envelope: &forge_crypto::service::EnvelopeService,
    repo: &Repository,
    bearer_token: bool,
) -> Result<Option<Credentials>, RepoError> {
    if repo.upstream_username.is_none() && bearer_token {
        return Ok(upstream_password(pool, envelope, repo)
            .await?
            .map(|(password, remote_url)| {
                let url = remote_url
                    .or_else(|| repo.remote_url.clone())
                    .unwrap_or_default();
                Credentials::for_url(&url, String::new(), password).bearer_without_username(true)
            }));
    }
    upstream_credentials(pool, envelope, repo).await
}

/// Key of an in-flight first-time `.nupkg` fetch: `(repository id, lowercase
/// id, version)`.
type InflightKey = (i64, String, String);

/// Process-wide registry of in-flight first-time fetches. Entries are weak so a
/// finished fetch frees its slot as soon as the last waiter drops the gate.
static INFLIGHT: std::sync::LazyLock<
    std::sync::Mutex<
        std::collections::HashMap<InflightKey, std::sync::Weak<tokio::sync::Mutex<()>>>,
    >,
> = std::sync::LazyLock::new(Default::default);

/// The per-version gate serializing first-time fetches within this process.
/// [`ProxyRepo`] is built per request, so the gate cannot live on it.
fn inflight_gate(repository_id: i64, lower_id: &str, version: &str) -> Arc<tokio::sync::Mutex<()>> {
    let mut map = INFLIGHT.lock().unwrap_or_else(|p| p.into_inner());
    let key = (repository_id, lower_id.to_string(), version.to_string());
    if let Some(gate) = map.get(&key).and_then(std::sync::Weak::upgrade) {
        return gate;
    }
    // Prune finished entries before growing the map.
    if map.len() >= 1024 {
        map.retain(|_, gate| gate.strong_count() > 0);
    }
    let gate = Arc::new(tokio::sync::Mutex::new(()));
    map.insert(key, Arc::downgrade(&gate));
    gate
}

/// Storage-backed proxy read implementation.
///
/// Constructed per request (cheap: clones of shared handles) with the resolved
/// repository row already in hand, or via [`ProxyRepo::new`] which resolves the
/// row by name on each call.
#[derive(Clone)]
pub struct ProxyRepo {
    pool: PgPool,
    format: Arc<dyn Format>,
    cas: Cas,
    cache: Cache,
    /// Pooled, timeout- and size-bounded upstream client.
    http: UpstreamHttp,
    /// Byte access to locally stored blobs (the cached `.nuspec`). `None` ⇒
    /// manifests are only served from upstream.
    blobs: Option<Arc<dyn BlobFetch>>,
    /// Envelope service decrypting the sealed `upstream_password_enc`.
    envelope: Arc<forge_crypto::service::EnvelopeService>,
    /// Counts `.nupkg` downloads and writes them in batches.
    downloads: Arc<DownloadTally>,
    /// How long a blob a replaced or deleted stored document named is kept
    /// before it is deleted (`outbox.grace_seconds`).
    delete_grace: Duration,
    /// Read only what Forge holds ([`Self::cached_only`]).
    cached_only: bool,
}

impl ProxyRepo {
    /// The lowered id to use in upstream URLs and cache rows, or `None` when
    /// `id` is not a well-formed package id ([`Format::validate_id`]). Every
    /// read entry point checks this first: the id is pasted into URLs sent
    /// with the repository's upstream credentials, so `x/../../admin?q=` must
    /// never get that far (and must never be recorded as a package).
    fn upstream_id(&self, id: &str) -> Option<String> {
        let lower = self.format.lower_id(id);
        self.format.validate_id(&lower).ok().map(|()| lower)
    }

    /// Build a proxy read facade over the process-wide default upstream client,
    /// decrypting the upstream password with `envelope`. It counts downloads
    /// in a tally of its own unless it is given the process's
    /// ([`Self::with_download_tally`]).
    pub fn new(
        pool: PgPool,
        format: Arc<dyn Format>,
        cas: Cas,
        cache: Cache,
        envelope: Arc<forge_crypto::service::EnvelopeService>,
    ) -> Self {
        ProxyRepo {
            downloads: DownloadTally::new(pool.clone()),
            pool,
            format,
            cas,
            cache,
            http: UpstreamHttp::shared_default(),
            blobs: None,
            envelope,
            delete_grace: Duration::seconds(DEFAULT_DELETE_GRACE_SECONDS),
            cached_only: false,
        }
    }

    /// Read only what Forge holds, as the web UI's package page does (#836):
    /// the cached version rows, the stored upstream documents whatever their
    /// age, the stored tags and the downloaded packages, as an offline proxy
    /// serves them. Nothing is asked of the upstream and nothing is
    /// discovered: a package the proxy holds nothing of has no versions.
    /// Unlike an offline proxy, the upstream's metadata and manifests are
    /// read from the stored documents, so the page has what a client's last
    /// request fetched.
    pub fn cached_only(mut self) -> Self {
        self.cached_only = true;
        self
    }

    /// Use `http` (built from the server's `[proxy]` config) for upstream
    /// traffic.
    pub fn with_http(mut self, http: UpstreamHttp) -> Self {
        self.http = http;
        self
    }

    /// Count downloads in `downloads`, shared with the other facades.
    pub fn with_download_tally(mut self, downloads: Arc<DownloadTally>) -> Self {
        self.downloads = downloads;
        self
    }

    /// Attach blob byte access so cached manifests can be served locally.
    pub fn with_blob_fetch(mut self, blobs: Arc<dyn BlobFetch>) -> Self {
        self.blobs = Some(blobs);
        self
    }

    /// Keep the blob a replaced or deleted stored document named for `grace`
    /// before it is deleted (`outbox.grace_seconds`), so that a read of it
    /// already under way completes.
    pub fn with_delete_grace(mut self, grace: Duration) -> Self {
        self.delete_grace = grace;
        self
    }

    /// The Basic credentials for `repo`'s upstream (see
    /// [`upstream_credentials`]).
    async fn credentials(&self, repo: &Repository) -> Result<Option<Credentials>, RepoError> {
        upstream_auth(
            &self.pool,
            &self.envelope,
            repo,
            self.format.upstream_bearer_token(),
        )
        .await
    }

    /// `url`, an upstream's of `repo`, as the log shows it.
    fn shown(repo: &Repository, url: &str) -> String {
        UrlRedactor::of(repo.remote_url.as_deref()).url(url)
    }

    /// [`Self::converse_verbatim`], with the URLs in the reason of a failure,
    /// which is logged, as the log shows them.
    async fn converse(
        &self,
        repo: &Repository,
        index: Option<&PersistedIndex>,
        op: api::UpstreamOp,
    ) -> Result<(api::UpstreamAnswer, UpstreamOrigins), RepoError> {
        let urls = UrlRedactor::of(repo.remote_url.as_deref());
        match self.converse_verbatim(repo, index, op, &urls).await {
            Ok((api::UpstreamAnswer::Failed(reason), origins)) => {
                Ok((api::UpstreamAnswer::Failed(urls.text(&reason)), origins))
            }
            Ok(answered) => Ok(answered),
            Err(RepoError::Storage(reason)) => Err(RepoError::Storage(urls.text(&reason))),
            Err(RepoError::Upstream(reason)) => Err(RepoError::Upstream(urls.text(&reason))),
            Err(RepoError::BadUpstream(reason)) => Err(RepoError::BadUpstream(urls.text(&reason))),
            Err(e) => Err(e),
        }
    }

    /// Run one upstream conversation: ask the format what to fetch for `op`,
    /// fetch it ([`Self::fetch`]), and ask again with everything fetched so
    /// far, until the format answers. `index` is the resolved upstream index
    /// (`None` while resolving it). Bounded to [`MAX_UPSTREAM_ROUNDS`] rounds
    /// and [`MAX_UPSTREAM_FETCHES`] fetches; the format runs off the async
    /// workers, as a format may take its time.
    ///
    /// The documents fetched are kept up to [`CONVERSATION_BUDGET_DOCUMENTS`]
    /// × `proxy.max_metadata_bytes` in all, those being read included
    /// ([`ConversationBudget`]): a document past that is not read into
    /// memory (and the conversation's later fetches are not sent), and the
    /// format is told so, as of any failed fetch.
    ///
    /// Only the origins the upstream points at are reached
    /// ([`UpstreamOrigins`]): the `remote_url`'s, those `index` recorded, and
    /// those the documents fetched in earlier rounds name. A fetch anywhere
    /// else is not sent ([`Self::refuse`]), and a package URL anywhere else
    /// is answered as an upstream failure. Returns the answer with the
    /// origins the conversation could reach at its end, which resolving the
    /// index records.
    async fn converse_verbatim(
        &self,
        repo: &Repository,
        index: Option<&PersistedIndex>,
        op: api::UpstreamOp,
        urls: &UrlRedactor,
    ) -> Result<(api::UpstreamAnswer, UpstreamOrigins), RepoError> {
        use futures_util::StreamExt;
        let remote = api::Remote {
            url: repo.remote_url.clone().unwrap_or_default(),
            index: index.map(PersistedIndex::index),
            options: repo.format_options(),
        };
        let mut origins = UpstreamOrigins::new(
            &remote.url,
            index
                .and_then(|index| index.named_origins.clone())
                .unwrap_or_default(),
        );
        let mut fetched: Vec<api::FetchResult> = Vec::new();
        // A fetch found the upstream unavailable, or refusing the proxy: the
        // format's failed answer is then the upstream's outage or refusal,
        // not a fault of the proxy.
        let mut trouble = Trouble::None;
        // The bytes of the bodies in `fetched` and of those being read.
        let budget = ConversationBudget::new(
            self.http.config().max_metadata_bytes,
            self.format.id(),
            &repo.name,
            urls.clone(),
        );
        let mut reserved: Vec<Reserved> = Vec::new();
        // A search's pages and an import's walk of the upstream are
        // documents of the client's query or the walk's offset, read once:
        // they are not stored for the other instances ([`Self::fetch`]).
        let keep = !matches!(
            op,
            api::UpstreamOp::Search(_) | api::UpstreamOp::Packages { .. }
        );
        // The documents' bytes in the instance's budget ([`Self::fetch_held`]),
        // given back when the conversation ends. They go into the format's
        // task with the documents: a request dropped while the format reads
        // them gives them back once it is done, not before.
        let mut holds: Vec<Held> = Vec::new();
        for _ in 0..MAX_UPSTREAM_ROUNDS {
            let format = self.format.clone();
            let (asked, round) = (remote.clone(), op.clone());
            let (step, back, kept) = tokio::task::spawn_blocking(move || {
                let step = format.upstream(&asked, &round, &fetched);
                (step, fetched, holds)
            })
            .await
            .map_err(|e| RepoError::Storage(format!("upstream protocol: {e}")))?;
            fetched = back;
            holds = kept;
            let wanted = match step
                .map_err(|e| RepoError::Storage(format!("upstream protocol: {e}")))?
            {
                api::UpstreamStep::Done(api::UpstreamAnswer::Package(url))
                    if !origins.permits(&url) =>
                {
                    tracing::warn!(format = %self.format.id(), repo = %repo.name, url = %urls.url(&url), "the format answered a package URL on an origin neither the remote_url nor a document fetched from the upstream names; not downloaded");
                    let reason = format!(
                        "upstream package {url}: not downloaded, its origin is neither the \
                             remote_url's nor named by a document fetched from the upstream"
                    );
                    return Ok((api::UpstreamAnswer::Failed(reason), origins));
                }
                api::UpstreamStep::Done(api::UpstreamAnswer::File(Some(url)))
                    if !origins.permits(&url) =>
                {
                    tracing::warn!(format = %self.format.id(), repo = %repo.name, url = %urls.url(&url), "the format answered a file URL on an origin neither the remote_url nor a document fetched from the upstream names; not downloaded");
                    let reason = format!(
                        "upstream file {url}: not downloaded, its origin is neither the \
                             remote_url's nor named by a document fetched from the upstream"
                    );
                    return Ok((api::UpstreamAnswer::Failed(reason), origins));
                }
                api::UpstreamStep::Done(api::UpstreamAnswer::Located(location))
                    if !origins.permits(&location.url) =>
                {
                    tracing::warn!(format = %self.format.id(), repo = %repo.name, url = %urls.url(&location.url), "the format answered a package URL on an origin neither the remote_url nor a document fetched from the upstream names; not downloaded");
                    let reason = format!(
                        "upstream package {}: not downloaded, its origin is neither the \
                             remote_url's nor named by a document fetched from the upstream",
                        location.url
                    );
                    return Ok((api::UpstreamAnswer::Failed(reason), origins));
                }
                api::UpstreamStep::Done(api::UpstreamAnswer::Failed(reason))
                    if trouble == Trouble::Unavailable
                        || (trouble == Trouble::RateLimited
                            && !matches!(op, api::UpstreamOp::Search(_))) =>
                {
                    return Err(RepoError::Upstream(reason));
                }
                api::UpstreamStep::Done(api::UpstreamAnswer::Failed(reason))
                    if trouble == Trouble::Refused =>
                {
                    return Err(RepoError::BadUpstream(reason));
                }
                api::UpstreamStep::Done(answer) => return Ok((answer, origins)),
                api::UpstreamStep::Fetch(wanted) => wanted,
            };
            if wanted.is_empty() || fetched.len() + wanted.len() > MAX_UPSTREAM_FETCHES {
                return Err(RepoError::Storage(format!(
                    "upstream protocol asked for {} fetches after {}",
                    wanted.len(),
                    fetched.len()
                )));
            }
            // Each fetch is judged by the origins known when the round
            // starts; what its document names counts from the next round.
            let results: Vec<(api::FetchResult, Vec<Origin>, Trouble, Option<Kept>)> =
                futures_util::stream::iter(wanted)
                    .map(|fetch| {
                        let permitted = origins.permits(&fetch.url);
                        let budget = &budget;
                        async move {
                            let (outcome, named, down, kept) = if !permitted {
                                (
                                    self.refuse(repo, &fetch.url),
                                    Vec::new(),
                                    Trouble::None,
                                    None,
                                )
                            } else if budget.exhausted() {
                                let reason =
                                    ConversationBudget::over_reason(&fetch.url, budget.0.bytes);
                                (
                                    api::Fetched::Failed(reason),
                                    Vec::new(),
                                    Trouble::None,
                                    None,
                                )
                            } else {
                                self.fetch_held(repo, &fetch, keep, budget).await
                            };
                            let result = api::FetchResult {
                                fetch,
                                outcome,
                                status: None,
                                headers: Vec::new(),
                            };
                            (result, named, down, kept)
                        }
                    })
                    .buffered(FETCH_CONCURRENCY)
                    .collect()
                    .await;
            for (result, named, down, kept) in results {
                origins.extend(named);
                fetched.push(result);
                trouble = trouble.max(down);
                if let Some((bytes, hold)) = kept {
                    reserved.push(bytes);
                    holds.push(hold);
                }
            }
        }
        Err(RepoError::Storage(format!(
            "upstream protocol needed more than {MAX_UPSTREAM_ROUNDS} rounds"
        )))
    }

    /// [`Self::fetch`], with the document's bytes held in the instance's
    /// budget ([`DocumentBudget`](crate::net::budget::DocumentBudget),
    /// `proxy.max_metadata_memory_bytes`). When they are not free, the
    /// document is let go while the conversation waits for them, up to the
    /// metadata timeout, then read again (from the local cache, or the
    /// stored copy, unless it expired meanwhile): a waiting conversation
    /// holds no document. When
    /// they do not come free, the fetch fails as an unavailable upstream
    /// does, and the request answers 503.
    async fn fetch_held(
        &self,
        repo: &Repository,
        fetch: &api::Fetch,
        keep: bool,
        conversation: &ConversationBudget,
    ) -> (api::Fetched, Vec<Origin>, Trouble, Option<Kept>) {
        let budget = self.http.document_budget();
        let (outcome, named, down, reserved) = self.fetch(repo, fetch, keep, conversation).await;
        let (size, reserved) = match (&outcome, reserved) {
            (api::Fetched::Found(body), Some(reserved)) => (body.len() as u64, reserved),
            _ => return (outcome, named, down, None),
        };
        if let Some(hold) = budget.try_hold(size) {
            return (outcome, named, down, Some((reserved, hold)));
        }
        // Let go for its conversation too: read again, it reserves its
        // bytes again.
        drop((outcome, reserved));
        let Some(mut hold) = budget.hold(size, self.http.config().metadata_timeout).await else {
            tracing::warn!(format = %self.format.id(), repo = %repo.name, url = %Self::shown(repo, &fetch.url), budget = budget.bytes(), "the upstream documents being read hold all of proxy.max_metadata_memory_bytes; not read");
            let reason = format!(
                "{}: not read, the upstream documents being read hold all of \
                 proxy.max_metadata_memory_bytes ({} bytes)",
                fetch.url,
                budget.bytes()
            );
            return (
                api::Fetched::Failed(reason),
                Vec::new(),
                Trouble::Unavailable,
                None,
            );
        };
        let (outcome, named, down, reserved) = self.fetch(repo, fetch, keep, conversation).await;
        // Read again after it expired, it may have grown: hold the rest too
        // when it is free, else read it anyway.
        if let api::Fetched::Found(body) = &outcome {
            if let Some(more) = (body.len() as u64)
                .checked_sub(size)
                .filter(|more| *more > 0)
                .and_then(|more| budget.try_hold(more))
            {
                hold.merge(more);
            }
        }
        (
            outcome,
            named,
            down,
            reserved.map(|reserved| (reserved, hold)),
        )
    }

    /// The outcome of a fetch on an origin the conversation may not reach
    /// ([`Self::converse`]): nothing is sent, and the format is told so.
    fn refuse(&self, repo: &Repository, url: &str) -> api::Fetched {
        tracing::warn!(format = %self.format.id(), repo = %repo.name, url = %Self::shown(repo, url), "the format asked for an upstream URL on an origin neither the remote_url nor a document fetched from the upstream names; not sent");
        api::Fetched::Failed(format!(
            "{url}: not sent, its origin is neither the remote_url's nor named by a document \
             fetched from the upstream"
        ))
    }

    /// GET one upstream document with the proxy's credentials, for as long
    /// as its freshness allows: through the local cache (never Redis: what
    /// an upstream answered decides what is downloaded and served) and, when
    /// the conversation `keep`s its documents, the copy stored for every
    /// instance ([`Self::fetch_stored`]). Read
    /// [cached only](Self::cached_only), the stored copy alone, as it is.
    /// Returns it with the origins its URLs name ([`named_origins`]).
    ///
    /// A 404 is cached only for an immutable document: a metadata 404 (a
    /// package the upstream does not know yet) is what the not-found
    /// markers track, and they are cleared as soon as the package turns up.
    /// The [`Trouble`] says whether a failed fetch found the upstream
    /// unavailable ([`UpstreamError::is_unavailable`]) or refusing the proxy
    /// ([`UpstreamError::is_refusal`]).
    ///
    /// A document comes with its bytes [`Reserved`] in the `budget` of its
    /// conversation, reserved before it was read into memory, wherever it
    /// was read from; one that does not fit fails the fetch
    /// ([`ConversationBudget::over`]) and is cached nowhere for it.
    async fn fetch(
        &self,
        repo: &Repository,
        fetch: &api::Fetch,
        keep: bool,
        budget: &ConversationBudget,
    ) -> (api::Fetched, Vec<Origin>, Trouble, Option<Reserved>) {
        let ttl = match fetch.freshness {
            api::Freshness::Metadata => Self::metadata_ttl(repo).to_std().unwrap_or_default(),
            api::Freshness::Immutable => IMMUTABLE_FETCH_TTL,
        };
        // What the fetch accepts is part of what it is (npm's abbreviated
        // and full packuments share a URL).
        let key = match &fetch.accept {
            Some(accept) => format!("{}/{}\n{accept}", Self::upstream_scope(repo), fetch.url),
            None => format!("{}/{}", Self::upstream_scope(repo), fetch.url),
        };
        // The reservation of the document this call read from the upstream
        // or the stored copy, which the cache's factory cannot return.
        let filled: std::sync::Mutex<Option<Reserved>> = std::sync::Mutex::new(None);
        let mut attempts = 0;
        let read: Result<(CachedFetch, Option<Reserved>), Option<FetchFailure>> = loop {
            attempts += 1;
            let read = if self.cached_only {
                // Read cached only, the stored copy is read as it is, past the
                // local cache: a stale copy must not be kept there for the
                // reads that ask the upstream, which share its key, and a fetch
                // from the upstream under way there is not waited for. A
                // document that is not stored is not fetched.
                if keep {
                    Box::pin(self.fetch_stored_apart(repo, fetch, ttl, budget))
                        .await
                        .map(|(found, _, reserved)| (found, reserved))
                } else {
                    Err(Some(FetchFailure::local(format!(
                        "{}: not fetched, only what Forge holds is read",
                        fetch.url
                    ))))
                }
            } else {
                let filled = &filled;
                let cached = self
                    .cache
                    .get_or_try_insert_local_encoded_with_tags_expiring(
                        NS_UPSTREAM_FETCH,
                        &key,
                        &[],
                        ttl,
                        || {
                            // On the heap: up to four of these are in flight per round
                            // of a conversation, each deep in the request's future.
                            Box::pin(async move {
                                let (cached, ttl, reserved) = if keep {
                                    self.fetch_stored_apart(repo, fetch, ttl, budget).await?
                                } else {
                                    match self.request(repo, fetch, None, budget).await? {
                                        Answer::Sent {
                                            bytes,
                                            named,
                                            reserved,
                                            ..
                                        } => (
                                            CachedFetch::Found { body: bytes, named },
                                            ttl,
                                            Some(reserved),
                                        ),
                                        Answer::NotFound => (Self::not_found(fetch)?, ttl, None),
                                        Answer::TooLarge(reason) => {
                                            (CachedFetch::TooLarge { reason }, ttl, None)
                                        }
                                        Answer::NotModified(_) => {
                                            return Err(Some(Self::unasked_304(fetch)));
                                        }
                                    }
                                };
                                *filled.lock().unwrap_or_else(|e| e.into_inner()) = reserved;
                                Ok::<_, Option<FetchFailure>>((cached, ttl))
                            })
                        },
                    )
                    .await;
                match cached {
                    Ok(cached) => {
                        // Read by this call, its bytes are reserved; read by
                        // another (cached already, or being read for both),
                        // they are reserved before the cache's copy is
                        // decoded.
                        let reserved = filled.lock().unwrap_or_else(|e| e.into_inner()).take();
                        let reserved = match reserved {
                            Some(reserved) => Ok(Some(reserved)),
                            None => match serde_json::from_slice(cached.json()) {
                                Ok(CachedFetchSize::Found { body, .. }) => {
                                    budget.reserve(&fetch.url, body.0).map(Some).map_err(Some)
                                }
                                _ => Ok(None),
                            },
                        };
                        reserved.map(|reserved| (cached.decode(), reserved))
                    }
                    Err(failure) => Err(failure),
                }
            };
            match read {
                // Another conversation was reading the document for this one
                // too, and had no budget left for it: that says nothing of
                // this one's.
                Err(Some(failure))
                    if failure.over.is_some()
                        && !budget.is_over(&failure)
                        && attempts < FETCH_ATTEMPTS => {}
                read => break read,
            }
        };
        match read {
            Ok((CachedFetch::Found { body, named }, Some(reserved))) => {
                let reserved = reserved.read(body.len() as u64);
                (
                    api::Fetched::Found(body),
                    named,
                    Trouble::None,
                    Some(reserved),
                )
            }
            Ok((CachedFetch::Found { .. }, None)) => (
                api::Fetched::Failed(format!("{}: read without its bytes reserved", fetch.url)),
                Vec::new(),
                Trouble::None,
                None,
            ),
            Ok((CachedFetch::NotFound, _)) | Err(None) => {
                (api::Fetched::NotFound, Vec::new(), Trouble::None, None)
            }
            Ok((CachedFetch::TooLarge { reason }, _)) => (
                api::Fetched::Failed(reason),
                Vec::new(),
                Trouble::None,
                None,
            ),
            Err(Some(failure)) => (
                api::Fetched::Failed(failure.reason),
                Vec::new(),
                failure.trouble,
                None,
            ),
        }
    }

    /// How a 404 of `fetch` is cached: as such for an immutable document,
    /// not at all (`Err(None)`) for metadata.
    fn not_found(fetch: &api::Fetch) -> Result<CachedFetch, Option<FetchFailure>> {
        match fetch.freshness {
            api::Freshness::Immutable => Ok(CachedFetch::NotFound),
            api::Freshness::Metadata => Err(None),
        }
    }

    /// The failure of an upstream that answered `304 Not Modified` to a
    /// request that asked nothing of the kind.
    fn unasked_304(fetch: &api::Fetch) -> FetchFailure {
        FetchFailure::local(format!(
            "{}: the upstream answered 304 Not Modified to an unconditional request",
            fetch.url
        ))
    }

    /// [`Self::fetch_stored`] in a task of its own, from a fresh stack: the
    /// stored copy's reads and writes (the database, the object store) would
    /// add their depth to the request's, deep already at this point.
    async fn fetch_stored_apart(
        &self,
        repo: &Repository,
        fetch: &api::Fetch,
        ttl: std::time::Duration,
        budget: &ConversationBudget,
    ) -> Result<Stored, Option<FetchFailure>> {
        let (this, repo, fetch) = (self.clone(), repo.clone(), fetch.clone());
        let url = fetch.url.clone();
        let budget = budget.clone();
        tokio::spawn(
            async move { this.fetch_stored(&repo, &fetch, ttl, &budget).await }
                .instrument(tracing::Span::current()),
        )
        .await
        .unwrap_or_else(|e| Err(Some(FetchFailure::local(format!("fetch {url}: {e}")))))
    }

    /// [`Self::fetch`] past the local cache, through the document stored for
    /// every instance (`proxy_document`, its bytes in the CAS): within the
    /// metadata TTL of when the upstream last sent or confirmed it (`ttl`),
    /// the stored copy is served without asking the upstream; past it, the
    /// upstream is asked with its validators (`If-None-Match`,
    /// `If-Modified-Since`), and a `304 Not Modified` serves it again and
    /// restarts its TTL, without a download. A document the upstream sends
    /// is stored (best effort: one that cannot be stored is served all the
    /// same), and one it no longer has, or no longer serves within the size
    /// limit, is deleted.
    ///
    /// The stored copy stands only for the upstream it came from: it is
    /// served without asking only while the repository still has the
    /// `remote_url` and `updated_at` it was fetched or confirmed under (an
    /// edit of the repository has it revalidated), and its validators are
    /// sent only to that `remote_url`. A copy larger than
    /// `proxy.max_metadata_bytes` is not used. An offline proxy serves its
    /// stored copy whatever its age, and asks nothing. Returns the document
    /// with how long the local cache may keep it (what is left of its TTL)
    /// and its bytes in the conversation's `budget`, reserved before it was
    /// read.
    async fn fetch_stored(
        &self,
        repo: &Repository,
        fetch: &api::Fetch,
        ttl: std::time::Duration,
        budget: &ConversationBudget,
    ) -> Result<Stored, Option<FetchFailure>> {
        let key = proxy_document_dao::key(&fetch.url, fetch.accept.as_deref());
        let limit = self.http.config().max_metadata_bytes;
        let stored = match proxy_document_dao::read(&self.pool, repo.id, &key).await {
            Ok(stored) => stored.filter(|doc| {
                Some(doc.remote_url.as_str()) == repo.remote_url.as_deref()
                    && u64::try_from(doc.size).is_ok_and(|size| size <= limit)
            }),
            Err(e) => {
                tracing::warn!(repo = %repo.name, url = %Self::shown(repo, &fetch.url), error = %e, "the stored upstream document could not be looked up; asking the upstream");
                None
            }
        };
        if let Some(doc) = &stored {
            let age = std::time::Duration::try_from_secs_f64(doc.age_seconds.max(0.0))
                .unwrap_or(std::time::Duration::MAX);
            let fresh = doc.repository_updated_at == repo.updated_at && age < ttl;
            if fresh || !repo.online {
                if let Some((found, reserved)) = self.read_stored(repo, fetch, doc, budget).await? {
                    forge_telemetry::proxy::upstream_document(&repo.name, DocumentSource::Stored);
                    let left = if fresh { ttl - age } else { ttl };
                    return Ok((found, left, Some(reserved)));
                }
            }
        }
        if !repo.online {
            return Err(Some(FetchFailure::local(format!(
                "{}: not fetched, the proxy is offline",
                fetch.url
            ))));
        }
        // What the upstream is asked whether it changed.
        let mut basis = stored.as_ref().and_then(|doc| {
            let validators = Validators {
                etag: doc.etag.clone(),
                last_modified: doc.last_modified.clone(),
            };
            (!validators.is_empty()).then_some((doc, validators))
        });
        loop {
            let asked = basis.as_ref().map(|(_, validators)| validators);
            match self.request(repo, fetch, asked, budget).await? {
                Answer::NotModified(sent) => {
                    let Some((doc, _)) = basis.take() else {
                        return Err(Some(Self::unasked_304(fetch)));
                    };
                    let Some((found, reserved)) =
                        self.read_stored(repo, fetch, doc, budget).await?
                    else {
                        // Unreadable after all: ask for the document itself.
                        continue;
                    };
                    if let Err(e) = proxy_document_dao::confirm(
                        &self.pool,
                        doc.id,
                        &doc.blob_sha256,
                        sent.etag.as_deref(),
                        sent.last_modified.as_deref(),
                        repo.updated_at,
                    )
                    .await
                    {
                        tracing::warn!(repo = %repo.name, url = %Self::shown(repo, &fetch.url), error = %e, "the upstream's confirmation of a stored document could not be recorded");
                    }
                    forge_telemetry::proxy::upstream_document(
                        &repo.name,
                        DocumentSource::Revalidated,
                    );
                    return Ok((found, ttl, Some(reserved)));
                }
                Answer::Sent {
                    bytes,
                    named,
                    validators,
                    reserved,
                } => {
                    forge_telemetry::proxy::upstream_document(
                        &repo.name,
                        DocumentSource::Downloaded,
                    );
                    self.store_document(repo, fetch, &bytes, &named, &validators)
                        .await;
                    return Ok((
                        CachedFetch::Found { body: bytes, named },
                        ttl,
                        Some(reserved),
                    ));
                }
                Answer::NotFound => {
                    if let Some(doc) = &stored {
                        self.drop_document(repo, fetch, doc).await;
                    }
                    return Self::not_found(fetch).map(|cached| (cached, ttl, None));
                }
                // It will not have shrunk by the next read: remembered like
                // a document, so that every read does not download up to
                // the limit again before it fails.
                Answer::TooLarge(reason) => {
                    if let Some(doc) = &stored {
                        self.drop_document(repo, fetch, doc).await;
                    }
                    return Ok((CachedFetch::TooLarge { reason }, ttl, None));
                }
            }
        }
    }

    /// GET `fetch` from the upstream with the proxy's credentials,
    /// conditionally on `validators` when there are some.
    ///
    /// The download stops at what the conversation's `budget` has left, when
    /// that is less than a whole document, and what was downloaded (to disk,
    /// past `proxy.spool_memory_bytes`) is read into memory only once its
    /// bytes are reserved.
    async fn request(
        &self,
        repo: &Repository,
        fetch: &api::Fetch,
        validators: Option<&Validators>,
        budget: &ConversationBudget,
    ) -> Result<Answer, FetchFailure> {
        let creds = self
            .credentials(repo)
            .await
            .map_err(|e| FetchFailure::local(e.to_string()))?;
        let auth = creds.as_ref().map(Credentials::auth);
        let failure = |e: UpstreamError| FetchFailure {
            trouble: Trouble::of(&e),
            reason: e.to_string(),
            over: None,
        };
        let whole = self.http.config().max_metadata_bytes;
        let limit = budget.left().min(whole);
        match self
            .http
            .for_repository(&repo.name, repo.remote_url.as_deref())
            .get_metadata_within(
                &fetch.url,
                auth.as_ref(),
                fetch.accept.as_deref(),
                validators,
                limit,
            )
            .await
        {
            Ok(Revalidated::Modified(body, validators)) => {
                let reserved = budget.reserve_to_encode(&fetch.url, body.len()).await?;
                let bytes = body.into_bytes().await.map_err(failure)?;
                // A document may be megabytes: read off the async workers.
                let (bytes, named) = tokio::task::spawn_blocking(move || {
                    let named = named_origins(&bytes);
                    (bytes, named)
                })
                .await
                .map_err(|e| FetchFailure::local(format!("read {}: {e}", fetch.url)))?;
                Ok(Answer::Sent {
                    bytes,
                    named: named.into_iter().collect(),
                    validators,
                    reserved,
                })
            }
            Ok(Revalidated::NotModified(validators)) => Ok(Answer::NotModified(validators)),
            Ok(Revalidated::NotFound) => Ok(Answer::NotFound),
            // Larger than what the budget had left, not than a document may
            // be: the conversation's failure, and nothing to remember of the
            // document.
            Err(UpstreamError::TooLarge { .. }) if limit < whole => Err(budget.over(&fetch.url)),
            Err(e @ UpstreamError::TooLarge { .. }) => Ok(Answer::TooLarge(e.to_string())),
            Err(e) => Err(failure(e)),
        }
    }

    /// The bytes of stored document `doc` of `fetch`, as cached, reserved
    /// in the conversation's `budget` before they are read; `None` when
    /// they cannot be read (the object store is down and the local blob
    /// cache does not have them, the object is gone).
    async fn read_stored(
        &self,
        repo: &Repository,
        fetch: &api::Fetch,
        doc: &ProxyDocument,
        budget: &ConversationBudget,
    ) -> Result<Option<(CachedFetch, Reserved)>, FetchFailure> {
        let Ok(size) = u64::try_from(doc.size) else {
            return Ok(None);
        };
        let blob = BlobRef {
            sha256: &doc.blob_sha256,
            s3_key: &doc.s3_key,
            size,
        };
        let reserved = budget.reserve_to_encode(&fetch.url, size).await?;
        Ok(match self.cas.read_all(blob).await {
            Ok(bytes) if bytes.len() as u64 == size => {
                // Written from an `Origin` when it was stored.
                let named = doc
                    .named_origins
                    .iter()
                    .filter_map(|origin| Origin::try_from(origin.clone()).ok())
                    .collect();
                Some((CachedFetch::Found { body: bytes, named }, reserved))
            }
            Ok(bytes) => {
                tracing::warn!(repo = %repo.name, sha256 = %doc.blob_sha256, size, read = bytes.len(), "a stored upstream document is not the size recorded; asking the upstream");
                None
            }
            Err(e) => {
                tracing::warn!(repo = %repo.name, sha256 = %doc.blob_sha256, error = %e, "a stored upstream document could not be read; asking the upstream");
                None
            }
        })
    }

    /// Store the document the upstream sent for `fetch` (`bytes`, naming
    /// `named`, with its `validators`) for every instance, replacing what
    /// was stored for it. Best effort: a document that cannot be stored (the
    /// object store is down, the temp space is full) is still served, and
    /// fetched again by the next instance that needs it.
    async fn store_document(
        &self,
        repo: &Repository,
        fetch: &api::Fetch,
        bytes: &[u8],
        named: &[Origin],
        validators: &Validators,
    ) {
        let Some(remote_url) = repo.remote_url.as_deref() else {
            return;
        };
        let limit = self.http.config().max_metadata_bytes;
        let stored = match self.cas.store(bytes, limit).await {
            Ok(stored) => stored,
            Err(e) => {
                tracing::warn!(repo = %repo.name, url = %Self::shown(repo, &fetch.url), error = %e, "an upstream document could not be stored; serving it unstored");
                return;
            }
        };
        let named: Vec<String> = named.iter().cloned().map(String::from).collect();
        let doc = NewProxyDocument {
            repository_id: repo.id,
            url: &fetch.url,
            accept: fetch.accept.as_deref(),
            sha256: &stored.sha256,
            size: stored.size as i64,
            named_origins: &named,
            etag: validators.etag.as_deref(),
            last_modified: validators.last_modified.as_deref(),
            remote_url,
            repository_updated_at: repo.updated_at,
        };
        let recorded = async {
            let mut tx = forge_db::begin(&self.pool).await?;
            proxy_document_dao::store(&mut tx, &doc, stored.ingest_token, self.delete_grace)
                .await?;
            tx.commit().await
        }
        .await;
        if let Err(e) = recorded {
            tracing::warn!(repo = %repo.name, url = %Self::shown(repo, &fetch.url), error = %e, "an upstream document could not be recorded; serving it unstored");
        }
    }

    /// Delete stored document `doc` of `fetch`, which the upstream no longer
    /// has (or no longer serves within the size limit). Best effort.
    async fn drop_document(&self, repo: &Repository, fetch: &api::Fetch, doc: &ProxyDocument) {
        let dropped = async {
            let mut tx = forge_db::begin(&self.pool).await?;
            proxy_document_dao::delete(&mut tx, doc.id, &doc.blob_sha256, self.delete_grace)
                .await?;
            tx.commit().await
        }
        .await;
        if let Err(e) = dropped {
            tracing::warn!(repo = %repo.name, url = %Self::shown(repo, &fetch.url), error = %e, "a stored upstream document the upstream no longer serves could not be deleted");
        }
    }

    /// The upstream URL of the file at `path` of proxy `repo`
    /// ([`api::UpstreamOp::File`], a files format), on an origin the
    /// upstream points at; `None` when the upstream cannot have it. The
    /// file store downloads and re-validates it.
    pub async fn file_url(
        &self,
        repo: &Repository,
        path: &str,
    ) -> Result<Option<api::FileLocation>, RepoError> {
        match self
            .converse_resolved(repo, api::UpstreamOp::File(path.to_string()))
            .await?
        {
            api::UpstreamAnswer::File(url) => Ok(url.map(api::FileLocation::at)),
            api::UpstreamAnswer::FileAt(location) => Ok(Some(location)),
            api::UpstreamAnswer::Failed(reason) => Err(RepoError::Storage(reason)),
            _ => Err(RepoError::Storage(
                "upstream protocol answered file with something else".into(),
            )),
        }
    }

    /// The upstream index, resolved, for `op` on `repo`.
    async fn converse_resolved(
        &self,
        repo: &Repository,
        op: api::UpstreamOp,
    ) -> Result<api::UpstreamAnswer, RepoError> {
        let index = Box::pin(self.upstream_index(repo)).await?;
        let (answer, _) = self.converse(repo, Some(&index), op).await?;
        Ok(answer)
    }

    /// Resolve the repository row by name, erroring if missing or not a proxy.
    /// Read [cached only](Self::cached_only), the row is taken for an offline
    /// one's: everything that would reach the upstream (its index, a stored
    /// document's revalidation, a download) serves what is stored instead.
    async fn proxy_repo(&self, repo: &str) -> Result<Repository, RepoError> {
        let mut row = repository_dao::find_repository_by_name(&self.pool, repo)
            .await?
            .ok_or_else(|| RepoError::RepoNotFound(repo.to_string()))?;
        if row.kind() != forge_db::model::RepoKind::Proxy {
            return Err(RepoError::WrongKind {
                name: repo.to_string(),
                kind: row.kind.clone(),
            });
        }
        if self.cached_only {
            row.online = false;
        }
        Ok(row)
    }

    /// The key prefix of everything cached from `repo`'s upstream: the
    /// repository (its id too, so a deleted-and-recreated repository starts
    /// afresh), a digest of its `remote_url`, so a repointed proxy never
    /// serves what the previous upstream answered, and the row's
    /// `updated_at`, so every repoint starts afresh too. Repointing resets
    /// what the proxy learned (`reset_for_new_upstream` deletes the listed
    /// versions not downloaded yet); without the timestamp, pointing back to
    /// an upstream within the metadata TTL found that upstream's "listing
    /// refreshed" marker still valid and served the emptied listing until
    /// it expired. The timestamp is also how an administrator invalidates
    /// the cache (`POST /admin/repositories/{name}/proxy-cache/invalidate`):
    /// every instance reads the row per request, so bumping it reaches them
    /// all, Redis or not. A digest rather than the URL itself keeps keys that
    /// append another URL unambiguous.
    pub fn upstream_scope(repo: &Repository) -> String {
        let digest = Sha256::digest(repo.remote_url.as_deref().unwrap_or_default());
        format!(
            "{}/{}/{}/{}",
            repo.name,
            repo.id,
            hex::encode(&digest[..8]),
            repo.updated_at.timestamp_micros()
        )
    }

    /// Cache key of the "listing refreshed" marker of `lower_id`.
    fn versions_key(repo: &Repository, lower_id: &str) -> String {
        format!("{}/{lower_id}", Self::upstream_scope(repo))
    }

    /// How long `repo` serves what its upstream last listed or sent before
    /// asking again (`metadata_ttl_seconds`, default
    /// [`DEFAULT_METADATA_TTL_SECONDS`]).
    pub fn metadata_ttl(repo: &Repository) -> Duration {
        Duration::seconds(
            repo.metadata_ttl_seconds
                .map(i64::from)
                .unwrap_or(DEFAULT_METADATA_TTL_SECONDS)
                .max(0),
        )
    }

    fn not_found_ttl(repo: &Repository) -> Duration {
        Duration::seconds(
            repo.not_found_ttl_seconds
                .map(i64::from)
                .unwrap_or(DEFAULT_NOT_FOUND_TTL_SECONDS),
        )
    }

    /// The database's clock. Every time this module compares with is written
    /// by Postgres (`first_seen_at`, `not_found_at`, `fetched_at`,
    /// `metadata_refreshed_at`), so comparing it with the application's clock
    /// would shift the package delay and the TTLs by the clock skew.
    async fn db_now(&self) -> Result<DateTime<Utc>, RepoError> {
        Ok(forge_db::db_now(&self.pool).await?)
    }

    /// The package delay of `repo`: its default and its overrides, resolved
    /// ([`PackageDelay::load`], cached per repository row).
    async fn package_delay(&self, repo: &Repository) -> Result<Arc<PackageDelay>, RepoError> {
        Ok(PackageDelay::load(&self.pool, repo).await?)
    }

    /// The delay of package `lower_id` and its versions released early.
    async fn package_gate(
        &self,
        repo: &Repository,
        lower_id: &str,
    ) -> Result<PackageGate, RepoError> {
        let delay = self.package_delay(repo).await?;
        Ok(PackageGate::load(&self.pool, repo.id, &delay, lower_id).await?)
    }

    /// Whether an administrator released `(lower_id, version)` from the
    /// package delay early.
    async fn released(
        &self,
        repo: &Repository,
        lower_id: &str,
        version: &str,
    ) -> Result<bool, RepoError> {
        Ok(
            forge_db::delay_release_dao::find(&self.pool, repo.id, lower_id, version)
                .await?
                .is_some(),
        )
    }

    /// Whether `(lower_id, version)`, first seen at `first_seen_at`, has
    /// cleared its package's delay (`applied`) and may now be served: it
    /// waited it out, or was released early. The releases are read only for
    /// a version still inside the delay.
    async fn version_cleared(
        &self,
        repo: &Repository,
        applied: &AppliedDelay,
        lower_id: &str,
        version: &str,
        first_seen_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<bool, RepoError> {
        if applied.cleared(first_seen_at, now) {
            return Ok(true);
        }
        self.released(repo, lower_id, version).await
    }

    /// Whether `row` carries a genuine-404 marker that is still within
    /// `not_found_ttl`. An expired marker hides nothing.
    fn not_found_live(
        repo: &Repository,
        row: &forge_db::model::ProxyCachedVersion,
        now: DateTime<Utc>,
    ) -> bool {
        row.not_found
            && row
                .not_found_at
                .is_some_and(|at| now - at < Self::not_found_ttl(repo))
    }

    /// Whether a (confirmed) cached-version row of the package `gate` is of
    /// may be enumerated by the flat index, registration and search: past
    /// the package's delay (or released from it early) and not hidden by a
    /// live not-found marker. Unconfirmed rows are filtered out in SQL.
    fn listable(
        repo: &Repository,
        gate: &PackageGate,
        row: &forge_db::model::ProxyCachedVersion,
        now: DateTime<Utc>,
    ) -> bool {
        !Self::not_found_live(repo, row, now) && gate.cleared(&row.version, row.first_seen_at, now)
    }

    // ── Upstream index (Task 8.1) ────────────────────────────────────────────

    /// Resolve `repo`'s upstream index ([`api::UpstreamOp::Index`]: for a
    /// NuGet V3 feed, the resources of its service index), reading through
    /// the per-instance cache (never Redis) and persisting to
    /// `proxy_upstream_index`.
    ///
    /// Layering:
    /// 1. **Cache** (`get_or_try_insert_local`, TTL = metadata_ttl) — per-instance
    ///    coalescing + short-circuit; a 2nd call within TTL never touches DB or
    ///    upstream.
    /// 2. **DB freshness** — on an L1 miss, if `proxy_upstream_index.fetched_at`
    ///    is within metadata_ttl, reuse it without a network call. Only a row
    ///    fetched from the current `remote_url` is used, fresh or stale, and
    ///    a row without the origins its documents named
    ///    ([`PersistedIndex::named_origins`]) is never fresh.
    /// 3. **Refresh** — otherwise resolve the index again (no DB transaction
    ///    or row lock held across the requests) and upsert it. Concurrent
    ///    instances may both refresh; the result is idempotent.
    ///
    /// The cache key is the [upstream scope](Self::upstream_scope) and the
    /// persisted row records its URL, so a changed upstream (or a
    /// deleted-and-recreated repository) never serves the old upstream's
    /// index.
    pub async fn resolve_upstream_index(&self, repo: &Repository) -> Result<String, RepoError> {
        Ok(self.upstream_index(repo).await?.index())
    }

    /// [`Self::resolve_upstream_index`], with the origins recorded with the
    /// index ([`PersistedIndex::named_origins`]).
    async fn upstream_index(&self, repo: &Repository) -> Result<PersistedIndex, RepoError> {
        let ttl = Self::metadata_ttl(repo);
        let remote_url = repo
            .remote_url
            .clone()
            .ok_or_else(|| RepoError::Storage("proxy repository has no remote_url".into()))?;
        let key = Self::upstream_scope(repo);
        // Read cached only, the persisted index as it is, past the local
        // cache: a stale one must not be kept there for the reads that ask
        // the upstream.
        if self.cached_only {
            return self.resolve_index_uncached(repo, ttl, &remote_url).await;
        }

        // The cache factory error must be `Clone` (moka coalescing shares an
        // `Arc<E>` across waiters); `RepoError` wraps non-`Clone` `sqlx::Error`,
        // so the factory yields a `SharedRepoError`, which keeps the error's
        // kind (an unavailable upstream stays one).
        // Local-only (never read from Redis): the index decides which host
        // packages are downloaded from, and a downloaded package is cached for
        // good, so a forged index in Redis would substitute packages (and its
        // origins would let the format reach any host).
        self.cache
            .get_or_try_insert_local(
                NS_UPSTREAM_INDEX,
                &key,
                ttl.to_std().unwrap_or_default(),
                || async {
                    self.resolve_index_uncached(repo, ttl, &remote_url)
                        .await
                        .map_err(SharedRepoError::from)
                },
            )
            .await
            .map_err(RepoError::from)
    }

    /// The uncached body of [`Self::upstream_index`]: DB-freshness
    /// short-circuit, offline handling, and refresh.
    async fn resolve_index_uncached(
        &self,
        repo: &Repository,
        ttl: Duration,
        remote_url: &str,
    ) -> Result<PersistedIndex, RepoError> {
        // An index resolved from another URL is not this upstream's: neither
        // reused nor fallen back to below.
        let persisted = proxy_dao::get_upstream_index(&self.pool, repo.id)
            .await?
            .and_then(|idx| {
                let stored: PersistedIndex = serde_json::from_value(idx.resources).ok()?;
                (stored.remote_url == remote_url).then_some((stored, idx.fetched_at))
            });
        if let Some((stored, fetched_at)) = &persisted {
            // A row without the origins its documents named is resolved
            // again now, whatever its age.
            if stored.named_origins.is_some() && self.db_now().await? - *fetched_at < ttl {
                return Ok(stored.clone());
            }
        }

        // Offline: never fetch. Serve a persisted (possibly stale) index if present.
        if !repo.online {
            return match persisted {
                Some((stored, _)) => Ok(stored),
                None => Err(RepoError::Storage(
                    "proxy is offline and has no cached upstream index".into(),
                )),
            };
        }

        // An upstream that does not resolve (unreachable, a 404, a captive
        // portal or a gateway's error page the format does not recognize)
        // is an upstream failure, never stored over the last good index:
        // taken for an empty upstream, it would answer every id 404.
        let resolved = match self.converse(repo, None, api::UpstreamOp::Index).await {
            Ok((api::UpstreamAnswer::Index(index), origins)) => {
                match serde_json::from_str(&index) {
                    // The host's own fields are not the format's to write.
                    Ok(JsonValue::Object(index))
                        if PersistedIndex::HOST_KEYS
                            .iter()
                            .any(|key| index.contains_key(*key)) =>
                    {
                        Err(RepoError::Storage(format!(
                            "upstream {} resolved to an index that uses a key the \
                             host keeps ({})",
                            Self::shown(repo, remote_url),
                            PersistedIndex::HOST_KEYS.join(", ")
                        )))
                    }
                    Ok(JsonValue::Object(index)) => Ok((index, origins)),
                    _ => Err(RepoError::Storage(format!(
                        "upstream {} resolved to an index that is not a JSON object",
                        Self::shown(repo, remote_url)
                    ))),
                }
            }
            Ok((api::UpstreamAnswer::Failed(reason), _)) => Err(RepoError::Storage(reason)),
            Ok(_) => Err(RepoError::Storage(
                "upstream protocol answered index with something else".into(),
            )),
            Err(e) => Err(e),
        };
        let (index, origins) = match resolved {
            Ok(resolved) => resolved,
            Err(e) => {
                // A stale persisted index is better than failing every read
                // while the upstream is briefly unreachable.
                if let Some((stored, _)) = persisted {
                    tracing::warn!(repo = %repo.name, error = %e, "upstream index refresh failed; serving stale index");
                    return Ok(stored);
                }
                return Err(e);
            }
        };
        let stored = PersistedIndex {
            remote_url: remote_url.to_string(),
            named_origins: Some(origins.named().clone()),
            index,
        };
        let resources_json = serde_json::to_value(&stored)
            .map_err(|e| RepoError::Storage(format!("serialize the upstream index: {e}")))?;

        sqlx::query!(
            r#"
            INSERT INTO proxy_upstream_index (repository_id, resources, fetched_at, etag)
            VALUES ($1, $2, now(), NULL)
            ON CONFLICT (repository_id)
            DO UPDATE SET resources = EXCLUDED.resources, fetched_at = EXCLUDED.fetched_at, etag = EXCLUDED.etag
            "#,
            repo.id,
            resources_json,
        )
        .execute(&self.pool)
        .await?;

        Ok(stored)
    }

    // ── Metadata discovery: enumerate upstream versions (Task 8.2) ───────────

    /// Discover the upstream versions of `lower_id`, recording each as a
    /// `proxy_cached_version` (first sighting stamps `first_seen_at`). Returns
    /// the recorded rows (post-upsert) for the caller to delay-gate.
    ///
    /// The upstream listing is fetched at most once per metadata TTL (the
    /// fresh marker lives in the shared cache, so it also coalesces concurrent
    /// requests). Offline ⇒ serves only existing cached rows; a genuine
    /// upstream 404 sets the negative cache on a synthetic row and returns
    /// empty.
    async fn discover_versions(
        &self,
        repo: &Repository,
        lower_id: &str,
    ) -> Result<Vec<forge_db::model::ProxyCachedVersion>, RepoError> {
        // What is held, as it is: a look at the cache is no lookup of the
        // upstream to count.
        if self.cached_only {
            return self.cached_rows(repo.id, lower_id).await;
        }
        let mut lookup = Lookup::start(&repo.name, LookupKind::Metadata);
        let span = lookup.span();
        let result = self
            .discover(repo, lower_id, &mut lookup)
            .instrument(span)
            .await;
        let outcome = match &result {
            Ok(_) => lookup.marked().unwrap_or(Outcome::Hit),
            Err(e) => error_outcome(e, lookup.marked()),
        };
        lookup.finish(outcome);
        result
    }

    /// [`Self::discover_versions`], marking what it finds on `lookup`.
    async fn discover(
        &self,
        repo: &Repository,
        lower_id: &str,
        lookup: &mut Lookup,
    ) -> Result<Vec<forge_db::model::ProxyCachedVersion>, RepoError> {
        // Offline: only what we already cached.
        if !repo.online {
            lookup.mark(Outcome::Offline);
            return self.cached_rows(repo.id, lower_id).await;
        }
        // The upstream failed a listing moments ago: what is cached is
        // served without waiting for it again.
        if self.upstream_listing_failed(repo).await {
            let rows = self.cached_rows(repo.id, lower_id).await?;
            if !rows.is_empty() {
                lookup.mark(Outcome::StaleServed);
                return Ok(rows);
            }
        }

        let fetched = std::sync::atomic::AtomicBool::new(false);
        let mut refreshed = self.listing_refreshed(repo, lower_id, &fetched).await;
        // "The upstream does not know the id" is cached for the metadata
        // TTL, but stands only while the id's not-found marker does
        // (`not_found_ttl_seconds`, which may be shorter, or 0): past it,
        // the upstream is asked again.
        if matches!(refreshed, Ok(false)) && !self.negative_cached(repo, lower_id, "*").await? {
            self.cache
                .invalidate(NS_UPSTREAM_VERSIONS, &Self::versions_key(repo, lower_id))
                .await;
            refreshed = self.listing_refreshed(repo, lower_id, &fetched).await;
        }
        let fetched = fetched.load(std::sync::atomic::Ordering::Relaxed);
        match refreshed {
            Ok(true) => {
                lookup.mark(if fetched {
                    Outcome::Fetched
                } else {
                    Outcome::Hit
                });
                self.cached_rows(repo.id, lower_id).await
            }
            Ok(false) => {
                lookup.mark(if fetched {
                    Outcome::NotFound
                } else {
                    Outcome::NegativeCached
                });
                Ok(Vec::new())
            }
            Err(e) => {
                // Degrade to what is already cached locally rather than
                // failing a restore that could be served. An outage keeps
                // doing so for a while without asking the upstream; a
                // listing that failed for this id alone (an unusable
                // document) is no reason to stop asking for the others.
                let e = RepoError::from(e);
                let outage = matches!(e, RepoError::Upstream(_));
                let _ = self
                    .cache
                    .get_or_try_insert_local(
                        NS_PACKAGE_LISTING_FAILED,
                        &Self::versions_key(repo, lower_id),
                        UPSTREAM_LISTING_BACKOFF,
                        || async { Ok::<_, ()>(true) },
                    )
                    .await;
                if outage {
                    let _ = self
                        .cache
                        .get_or_try_insert_local(
                            NS_UPSTREAM_LISTING_FAILED,
                            &Self::upstream_scope(repo),
                            UPSTREAM_LISTING_BACKOFF,
                            || async { Ok::<_, ()>(true) },
                        )
                        .await;
                }
                let rows = self.cached_rows(repo.id, lower_id).await?;
                if rows.is_empty() {
                    return Err(e);
                }
                lookup.mark(Outcome::StaleServed);
                if outage {
                    tracing::warn!(repo = %repo.name, id = %lower_id, error = %e, "upstream version listing failed; serving cached versions for a minute");
                } else {
                    tracing::warn!(repo = %repo.name, id = %lower_id, error = %e, "upstream version listing failed; serving cached versions");
                }
                Ok(rows)
            }
        }
    }

    /// Whether a version listing of `repo`'s upstream failed within the last
    /// [`UPSTREAM_LISTING_BACKOFF`].
    async fn upstream_listing_failed(&self, repo: &Repository) -> bool {
        self.failure_marked(NS_UPSTREAM_LISTING_FAILED, &Self::upstream_scope(repo))
            .await
    }

    /// Whether `repo`'s upstream failed to list package `lower_id` within the
    /// last minute, on this instance: unreachable (whichever package it was
    /// asked for), or answering this one unusably (its credentials refused,
    /// say). Reads serve what is cached meanwhile, so nothing but this tells
    /// a caller that a refresh did not happen. A listing that succeeded since
    /// does not clear it: ask only of a listing that is still due.
    pub async fn listing_failed(&self, repo: &Repository, lower_id: &str) -> bool {
        self.upstream_listing_failed(repo).await
            || self
                .failure_marked(
                    NS_PACKAGE_LISTING_FAILED,
                    &Self::versions_key(repo, lower_id),
                )
                .await
    }

    /// Whether `key` is marked in `namespace`, a namespace of failures.
    async fn failure_marked(&self, namespace: &'static str, key: &str) -> bool {
        // Lookup only: the factory never yields a value, so a miss caches
        // nothing.
        self.cache
            .get_or_try_insert_local(namespace, key, UPSTREAM_LISTING_BACKOFF, || async {
                Err::<bool, ()>(())
            })
            .await
            .is_ok()
    }

    /// Refresh `lower_id`'s listing ([`Self::refresh_versions`]) unless it
    /// was refreshed within the metadata TTL (the cache coalesces concurrent
    /// refreshes, across instances too). `Ok(false)`: the upstream does not
    /// know the id.
    ///
    /// `fetched` is set when this call asked the upstream itself.
    async fn listing_refreshed(
        &self,
        repo: &Repository,
        lower_id: &str,
        fetched: &std::sync::atomic::AtomicBool,
    ) -> Result<bool, SharedRepoError> {
        let ttl = Self::metadata_ttl(repo).to_std().unwrap_or_default();
        self.cache
            .get_or_try_insert_with(
                NS_UPSTREAM_VERSIONS,
                &Self::versions_key(repo, lower_id),
                ttl,
                || async {
                    fetched.store(true, std::sync::atomic::Ordering::Relaxed);
                    Box::pin(self.refresh_versions(repo, lower_id))
                        .await
                        .map_err(SharedRepoError::from)
                },
            )
            .await
    }

    /// Fetch the upstream's version listing of `lower_id`
    /// ([`api::UpstreamOp::Versions`]) and record every version. Returns
    /// `false` when the upstream does not know the id.
    async fn refresh_versions(&self, repo: &Repository, lower_id: &str) -> Result<bool, RepoError> {
        let answer = self
            .converse_resolved(repo, api::UpstreamOp::Versions(lower_id.to_string()))
            .await?;
        match answer {
            api::UpstreamAnswer::Versions(Some(mut versions)) => {
                // A version the format does not normalize is not the
                // package's: one longer than the format allows would fail
                // the whole listing's insert, so it is left out.
                versions.retain(|v| self.format.normalize_version(v).is_ok());
                // Record each version's first sighting (idempotent, one round-trip),
                // then retire versions the upstream no longer lists (deleted
                // upstream; still missing one metadata TTL after the first
                // listing that left them out, since one partial listing is no
                // deletion) and drop a stale package-level not-found marker.
                // An empty listing retires nothing: a feed answers 404 for a
                // package without versions, so an empty 200 is a degraded
                // upstream (an offline or partially synced mirror), not a
                // deletion of every version, downloaded ones included.
                proxy_dao::upsert_cached_versions(&self.pool, repo.id, lower_id, &versions).await?;
                if !versions.is_empty() {
                    proxy_dao::reconcile_listing(
                        &self.pool,
                        repo.id,
                        lower_id,
                        &versions,
                        Self::metadata_ttl(repo).num_seconds(),
                    )
                    .await?;
                }
                // When, for the web UI's package page (best effort: it only
                // decides how old the page says it is, and when it refreshes).
                if let Err(e) = proxy_dao::record_listing(&self.pool, repo.id, lower_id).await {
                    tracing::warn!(repo = %repo.name, id = %lower_id, error = %e, "recording when the upstream listed the package failed");
                }
                let applied = self.package_delay(repo).await?.for_package(lower_id);
                if applied.delay_seconds > 0 {
                    self.date_delay_from_upstream(repo, &applied, lower_id)
                        .await;
                }
                Ok(true)
            }
            api::UpstreamAnswer::Versions(None) => {
                // Genuine upstream 404 for the whole package id → negative cache.
                // We model it on a synthetic `*` version row so a later request
                // can short-circuit without re-hitting upstream within the TTL.
                self.mark_not_found(repo.id, lower_id, "*").await?;
                Ok(false)
            }
            // An unusable listing is an upstream failure (what is cached is
            // served), never "no versions", which would retire them all:
            // the upstream answered, but not usably (502).
            api::UpstreamAnswer::Failed(reason) => Err(RepoError::BadUpstream(reason)),
            _ => Err(RepoError::Storage(
                "upstream protocol answered versions with something else".into(),
            )),
        }
    }

    /// Fetch all upstream-confirmed cached-version rows for `(repo, lower_id)`
    /// (never the synthetic negative-cache marker `version = "*"`, nor a row
    /// only the download singleflight created).
    async fn cached_rows(
        &self,
        repo_id: i64,
        lower_id: &str,
    ) -> Result<Vec<forge_db::model::ProxyCachedVersion>, RepoError> {
        let rows = sqlx::query_as!(
            forge_db::model::ProxyCachedVersion,
            r#"
            SELECT id, repository_id, name, version, listed, first_seen_at,
                   downloaded, metadata_refreshed_at, not_found, not_found_at
            FROM proxy_cached_version
            WHERE repository_id = $1 AND name = $2 AND version <> '*' AND confirmed
              AND NOT upstream_missing
            "#,
            repo_id,
            lower_id,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// Whether a genuine-404 negative-cache marker for `(repo, lower_id)` is
    /// still valid (within `not_found_ttl`).
    async fn negative_cached(
        &self,
        repo: &Repository,
        lower_id: &str,
        version: &str,
    ) -> Result<bool, RepoError> {
        let Some(row) =
            proxy_dao::get_cached_version(&self.pool, repo.id, lower_id, version).await?
        else {
            return Ok(false);
        };
        Ok(Self::not_found_live(repo, &row, self.db_now().await?))
    }

    /// Write/refresh a genuine-404 negative-cache marker.
    async fn mark_not_found(
        &self,
        repo_id: i64,
        lower_id: &str,
        version: &str,
    ) -> Result<(), RepoError> {
        sqlx::query!(
            r#"
            INSERT INTO proxy_cached_version
                (repository_id, name, version, listed, downloaded, not_found, not_found_at,
                 confirmed)
            VALUES ($1, $2, $3, false, false, true, now(), false)
            ON CONFLICT (repository_id, name, version)
            DO UPDATE SET not_found = true, not_found_at = now()
            "#,
            repo_id,
            lower_id,
            version,
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // ── Read-through download with row-lock singleflight (Task 8.2) ──────────

    /// Ensure the `.nupkg` for `(lower_id, version)` is cached locally, fetching
    /// it from upstream under a row-lock singleflight if needed. Returns the
    /// local [`NupkgLocation`], or `None` if the upstream lacks it (genuine 404)
    /// or it is delay-gated.
    ///
    /// A row marked `downloaded` whose local copy is gone (retention deleted the
    /// component, or reset `downloaded` itself) is fetched again; its
    /// `first_seen_at` is kept, so the package delay does not restart.
    async fn ensure_downloaded(
        &self,
        repo: &Repository,
        lower_id: &str,
        version: &str,
    ) -> Result<Option<NupkgLocation>, RepoError> {
        let mut lookup = Lookup::start(&repo.name, LookupKind::Package);
        let span = lookup.span();
        let result = self
            .download(repo, lower_id, version, &mut lookup)
            .instrument(span)
            .await;
        let outcome = match &result {
            Ok(Some(_)) => lookup.marked().unwrap_or(Outcome::Hit),
            Ok(None) => lookup.marked().unwrap_or(Outcome::NotFound),
            Err(e) => error_outcome(e, lookup.marked()),
        };
        lookup.finish(outcome);
        result
    }

    /// [`Self::ensure_downloaded`], marking what it finds on `lookup`.
    async fn download(
        &self,
        repo: &Repository,
        lower_id: &str,
        version: &str,
        lookup: &mut Lookup,
    ) -> Result<Option<NupkgLocation>, RepoError> {
        // The package's delay: the repository's default, or the first
        // override that matches it.
        let applied = self.package_delay(repo).await?.for_package(lower_id);

        // Already cached + downloaded + delay-cleared? Serve immediately.
        if let Some(row) =
            proxy_dao::get_cached_version(&self.pool, repo.id, lower_id, version).await?
        {
            let now = self.db_now().await?;
            if row.downloaded {
                if !self
                    .version_cleared(repo, &applied, lower_id, version, row.first_seen_at, now)
                    .await?
                {
                    lookup.mark(Outcome::DelayGated);
                    return Ok(None);
                }
                if let Some(loc) = self.local_nupkg(repo.id, lower_id, version).await? {
                    return Ok(Some(loc));
                }
                // Marked downloaded but the local copy is gone: re-fetch below.
            } else if Self::not_found_live(repo, &row, now) {
                // A still-valid genuine-404 marker short-circuits (no upstream call).
                lookup.mark(Outcome::NegativeCached);
                return Ok(None);
            }
        }

        // Offline and not (or no longer) cached locally ⇒ nothing to serve.
        if !repo.online {
            lookup.mark(Outcome::Offline);
            return Ok(None);
        }

        // Package delay: never fetch a version from upstream before its delay
        // window has passed. Fetching early would cache bytes that are later
        // served without asking the upstream again — so a release pulled
        // during the quarantine (the point of the delay) would still be
        // served afterwards. A version not confirmed yet is looked up in the
        // upstream listing first: that starts its delay clock. A version an
        // administrator released early is fetched like one without a delay.
        if applied.delay_seconds > 0
            && !self.released(repo, lower_id, version).await?
            && !self
                .delay_cleared_upstream(repo, &applied, lower_id, version)
                .await?
        {
            lookup.mark(Outcome::DelayGated);
            return Ok(None);
        }

        // Singleflight: guarantee a row exists, then lock it FOR UPDATE so
        // concurrent first-time downloads collapse to one upstream fetch. A row
        // created here is unconfirmed — never listed until the upstream
        // confirms the version (listing or successful download).
        proxy_dao::insert_unconfirmed_cached_version(&self.pool, repo.id, lower_id, version)
            .await?;

        // In-process singleflight: wait for any fetch of this version already
        // running on this instance; the gate tx below then sees `downloaded`
        // and serves the local copy instead of fetching again. Held (it is an
        // async mutex, not a DB lock) until this call returns.
        let gate = inflight_gate(repo.id, lower_id, version);
        let _inflight = gate.lock().await;

        // ── Singleflight gate (short tx, NO network/S3 held under the lock) ──
        //
        // Never hold a DB transaction across an S3/network call. We therefore
        // split the work into three phases:
        //   1. a short tx that locks the row, re-checks state, and decides
        //      whether this caller must perform the upstream fetch — then
        //      *commits immediately*, releasing the row lock;
        //   2. the bounded network I/O (upstream HTTP fetch streamed into a
        //      CAS temp file) and the S3 PUT, with NO transaction held;
        //   3. a second short tx that re-locks the row, re-checks (a racing
        //      caller may have finished in the meantime), and finalizes.
        {
            let mut tx = forge_db::begin(&self.pool).await?;
            let locked =
                proxy_dao::lock_or_insert_cached_version(&mut tx, repo.id, lower_id, version)
                    .await?;
            let now = forge_db::db_now(&mut *tx).await?;

            // Decide on the locked row, then release the lock before any
            // further query.
            tx.commit().await?;
            if locked.downloaded {
                if !self
                    .version_cleared(repo, &applied, lower_id, version, locked.first_seen_at, now)
                    .await?
                {
                    lookup.mark(Outcome::DelayGated);
                    return Ok(None);
                }
                // A racing caller already finished the fetch.
                if let Some(loc) = self.local_nupkg(repo.id, lower_id, version).await? {
                    return Ok(Some(loc));
                }
                // Self-heal: the local copy vanished. Clear `downloaded` so the
                // finalize below re-attaches fresh assets instead of serving
                // the missing copy (`first_seen_at` and confirmation stay).
                tracing::info!(repo = %repo.name, id = %lower_id, %version, "cached proxy package is missing locally; fetching it again");
                proxy_dao::mark_not_downloaded(&self.pool, locked.id).await?;
            } else if Self::not_found_live(repo, &locked, now) {
                // A still-valid genuine-404 marker short-circuits (no upstream call).
                lookup.mark(Outcome::NegativeCached);
                return Ok(None);
            }
            // This caller performs the fetch.
        }

        // Bytes rejected for their content recently: fail fast instead of
        // downloading them again on every client retry.
        if let Some(reason) = self.recent_rejection(repo, lower_id, version).await {
            return Err(RepoError::BadUpstream(format!(
                "upstream package {lower_id} {version} was rejected recently: {reason}"
            )));
        }

        // ── Network I/O — performed with NO transaction held ─────────────────
        // Where the package is, as the format's upstream protocol says (for
        // NuGet, `{flat container}{id}/{version}/{id}.{version}.nupkg`), on
        // an origin the upstream points at: [`Self::converse`] answers any
        // other as an upstream failure.
        let (url, digests) = match self
            .converse_resolved(
                repo,
                api::UpstreamOp::Package(api::PackageRef {
                    id: lower_id.to_string(),
                    version: version.to_string(),
                }),
            )
            .await?
        {
            api::UpstreamAnswer::Package(url) => (url, None),
            // The upstream publishes the package's digests: what is
            // downloaded must match them.
            api::UpstreamAnswer::Located(location) => {
                (location.url, Some((location.sha512, location.sha1)))
            }
            api::UpstreamAnswer::Failed(reason) => return Err(RepoError::Storage(reason)),
            _ => {
                return Err(RepoError::Storage(
                    "upstream protocol answered package with something else".into(),
                ))
            }
        };
        let requested_at = self.db_now().await?;
        // Decrypt-on-use: the plaintext lives only inside this request
        // (and the zeroizing secret wrapper) — never in a log or model.
        let resp = {
            let creds = self.credentials(repo).await?;
            let auth = creds.as_ref().map(Credentials::auth);
            self.http
                .for_repository(&repo.name, repo.remote_url.as_deref())
                .get(&url, RequestClass::Download, auth.as_ref())
                .await
                .map_err(upstream_err)?
        };

        // Below, the URL is named in errors only.
        let url = Self::shown(repo, &url);

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            // Genuine upstream 404 → negative cache on this exact version row.
            // Short tx; re-lock and only set the marker if no racing caller has
            // since downloaded it.
            let mut tx = forge_db::begin(&self.pool).await?;
            if let Some(row) =
                proxy_dao::lock_cached_version_for_update(&mut tx, repo.id, lower_id, version)
                    .await?
            {
                if !row.downloaded {
                    // A listing that confirmed the version after this request
                    // started outranks the 404 (a request racing publication,
                    // or a lagging CDN edge): do not hide a version the
                    // upstream has meanwhile vouched for.
                    sqlx::query!(
                        r#"
                        UPDATE proxy_cached_version SET not_found = true, not_found_at = now()
                        WHERE id = $1
                          AND NOT (confirmed AND metadata_refreshed_at IS NOT NULL
                                   AND metadata_refreshed_at >= $2)
                        "#,
                        row.id,
                        requested_at,
                    )
                    .execute(&mut *tx)
                    .await?;
                }
            }
            tx.commit().await?;
            return Ok(None);
        }
        if !resp.status().is_success() {
            lookup.mark(Outcome::UpstreamError);
            let reason = format!("upstream package fetch {url} returned {}", resp.status());
            return Err(if status_is_unavailable(resp.status()) {
                RepoError::Upstream(reason)
            } else if matches!(
                resp.status(),
                reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN
            ) {
                RepoError::BadUpstream(reason)
            } else {
                RepoError::Storage(reason)
            });
        }

        // Stream the body straight into a CAS temp file (size-capped while
        // copying; never buffered in memory).
        let max_bytes = self.http.config().max_package_bytes;
        if resp.content_length().is_some_and(|len| len > max_bytes) {
            return Err(self
                .reject(
                    repo,
                    lower_id,
                    version,
                    format!("upstream nupkg {url} exceeds {max_bytes} bytes"),
                )
                .await);
        }
        let body = futures_util::TryStreamExt::map_err(resp.bytes_stream(), |e| {
            std::io::Error::other(e.without_url())
        });
        let reader = tokio_util::io::StreamReader::new(body);
        let staged = match self.cas.stage(reader, max_bytes).await {
            Ok(staged) => {
                forge_telemetry::proxy::upstream_bytes(&repo.name, staged.size);
                lookup.mark(Outcome::Fetched);
                staged
            }
            Err(CasError::TooLarge { limit }) => {
                return Err(self
                    .reject(
                        repo,
                        lower_id,
                        version,
                        format!("upstream nupkg {url} exceeds {limit} bytes"),
                    )
                    .await)
            }
            Err(e @ CasError::StagingFull { .. }) => return Err(RepoError::Busy(e.to_string())),
            Err(other) => {
                return Err(RepoError::Storage(format!(
                    "read upstream nupkg {url}: {other}"
                )))
            }
        };

        if let Some((Some(sha512), _)) = &digests {
            if *sha512 != staged.sha512_base64 {
                return Err(self
                    .reject(
                        repo,
                        lower_id,
                        version,
                        format!("upstream package {url} does not match the SHA-512 its upstream publishes"),
                    )
                    .await);
            }
        }
        // Without a SHA-512, the SHA-1 the upstream publishes (npm's
        // `shasum`), computed while the package is parsed.
        let sha1 = match &digests {
            Some((None, Some(sha1))) => Some(sha1.to_ascii_lowercase()),
            _ => None,
        };

        // Parse from the temp file on the blocking pool to obtain the canonical
        // identity and the manifest, and summarize the manifest for
        // registration and search (stored with the component, like a push).
        let parsed = {
            let format = self.format.clone();
            let path = staged.read_path();
            tokio::task::spawn_blocking(move || {
                if let Some(expected) = sha1 {
                    use sha1::Digest;
                    use std::io::Read;
                    let mut hasher = sha1::Sha1::new();
                    let mut file = std::fs::File::open(&path)?;
                    let mut buf = vec![0u8; 64 * 1024];
                    loop {
                        let n = file.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        hasher.update(&buf[..n]);
                    }
                    if hex::encode(hasher.finalize()) != expected {
                        return Ok(Err(crate::domain::FormatError::InvalidPackage(
                            "the package does not match the SHA-1 its upstream publishes".into(),
                        )));
                    }
                }
                let mut file = std::fs::File::open(&path)?;
                Ok::<_, std::io::Error>(format.parse_upload(&mut file).map(|parsed| {
                    let summary = format.manifest_summary(&parsed.nuspec_bytes);
                    (parsed, summary)
                }))
            })
            .await
            .map_err(|e| RepoError::Storage(format!("parse upstream nupkg: {e}")))?
            .map_err(|e| RepoError::Storage(format!("parse upstream nupkg: {e}")))?
        };
        let (parsed, manifest_summary) = match parsed {
            Ok(parsed) => parsed,
            Err(e) => {
                return Err(self
                    .reject(
                        repo,
                        lower_id,
                        version,
                        format!("parse upstream nupkg {url}: {e}"),
                    )
                    .await)
            }
        };
        // Never cache a package under an identity it does not carry: a
        // misbehaving upstream must not be able to plant `evil 1.0.0` bytes at
        // `good/1.0.0`.
        if parsed.id != lower_id || parsed.version != version {
            return Err(self
                .reject(
                    repo,
                    lower_id,
                    version,
                    format!(
                        "upstream nupkg at {url} identifies as {} {}",
                        parsed.id, parsed.version
                    ),
                )
                .await);
        }

        // Promote into CAS (dedup applies across repos). S3 PUT — still NO tx.
        // While S3 is down (the local blob cache serves what it has), the
        // package cannot be stored: "try again later".
        let stored = self.cas.commit(staged).await.map_err(|e| {
            if e.is_unavailable() {
                RepoError::Busy(e.to_string())
            } else {
                RepoError::Storage(format!("cas store upstream nupkg: {e}"))
            }
        })?;
        let nuspec = self
            .cas
            .store(Cursor::new(parsed.nuspec_bytes.clone()), max_bytes)
            .await
            .map_err(|e| match e {
                e @ CasError::StagingFull { .. } => RepoError::Busy(e.to_string()),
                e if e.is_unavailable() => RepoError::Busy(e.to_string()),
                e => RepoError::Storage(format!("cas store upstream nuspec: {e}")),
            })?;

        let size = i64::try_from(stored.size)
            .map_err(|_| RepoError::Storage("nupkg size overflow".into()))?;
        let nuspec_size = i64::try_from(nuspec.size)
            .map_err(|_| RepoError::Storage("nuspec size overflow".into()))?;

        // ── Finalize (short tx) — re-lock, re-check, attach, mark downloaded. ─
        // An unconfirmed row pruned during the fetch is created again here.
        let mut tx = forge_db::begin(&self.pool).await?;
        let locked =
            proxy_dao::lock_or_insert_cached_version(&mut tx, repo.id, lower_id, version).await?;

        // A racing caller finished while we were fetching. The blob we stored is
        // already on disk (CAS dedup); just roll back and serve the local copy.
        if locked.downloaded {
            let now = forge_db::db_now(&mut *tx).await?;
            tx.rollback().await?;
            if !self
                .version_cleared(repo, &applied, lower_id, version, locked.first_seen_at, now)
                .await?
            {
                lookup.mark(Outcome::DelayGated);
                return Ok(None);
            }
            return self.local_nupkg(repo.id, lower_id, version).await;
        }

        // Insert the component if it is not already present (a prior metadata
        // discovery never inserts components, so normally absent here; after a
        // retention eviction the component is gone as well).
        let comp = match component_dao::find_component(&mut *tx, repo.id, lower_id, version).await?
        {
            Some(c) => c,
            None => {
                component_dao::insert_component(
                    &mut *tx,
                    NewComponent {
                        repository_id: repo.id,
                        name: lower_id.to_string(),
                        original_id: parsed.original_id.clone(),
                        version: version.to_string(),
                        version_original: parsed.version_original.clone(),
                        listed: locked.listed,
                    },
                )
                .await?
            }
        };
        if let Some(summary) = &manifest_summary {
            component_dao::set_manifest_summary(&mut *tx, comp.id, summary).await?;
        }
        // Attach the .nupkg / .nuspec assets if absent. Each blob reference is
        // taken only when its asset row is actually inserted; an unused ingest
        // lease simply expires.
        if asset_dao::find_asset(&mut *tx, comp.id, self.format.package_asset_path())
            .await?
            .is_none()
        {
            blob_dao::commit_ingest_and_incref(&mut tx, &stored.sha256, stored.ingest_token)
                .await?;
            asset_dao::insert_asset(
                &mut *tx,
                NewAsset {
                    component_id: comp.id,
                    path: self.format.package_asset_path().to_string(),
                    content_type: self.format.package_content_type().to_string(),
                    blob_sha256: stored.sha256.clone(),
                    size,
                    sha512_base64: Some(stored.sha512_base64.clone()),
                },
            )
            .await?;
        }
        if asset_dao::find_asset(&mut *tx, comp.id, self.format.manifest_asset_path())
            .await?
            .is_none()
        {
            blob_dao::commit_ingest_and_incref(&mut tx, &nuspec.sha256, nuspec.ingest_token)
                .await?;
            asset_dao::insert_asset(
                &mut *tx,
                NewAsset {
                    component_id: comp.id,
                    path: self.format.manifest_asset_path().to_string(),
                    content_type: self.format.manifest_content_type().to_string(),
                    blob_sha256: nuspec.sha256.clone(),
                    size: nuspec_size,
                    sha512_base64: None,
                },
            )
            .await?;
        }

        // Mark downloaded and confirmed; a row only the singleflight knew
        // restarts its delay window here (its first real sighting).
        let first_seen_at = proxy_dao::mark_downloaded(&mut tx, locked.id).await?;
        // The package evidently exists: drop a package-level not-found marker
        // so listings see it again.
        let marker_cleared = proxy_dao::clear_package_marker(&mut tx, repo.id, lower_id).await? > 0;

        tx.commit().await?;
        if marker_cleared {
            // The cached "unknown upstream" listing result goes with it.
            self.cache
                .invalidate(NS_UPSTREAM_VERSIONS, &Self::versions_key(repo, lower_id))
                .await;
        }

        // Delay gate on the recorded first sighting.
        let now = self.db_now().await?;
        if !self
            .version_cleared(repo, &applied, lower_id, version, first_seen_at, now)
            .await?
        {
            return Ok(None);
        }
        self.local_nupkg(repo.id, lower_id, version).await
    }

    /// Whether `(lower_id, version)` is confirmed upstream and past its
    /// package's delay (`applied`). A version without a confirmed row is
    /// looked up in the upstream listing first (refreshing it when stale),
    /// which confirms it and starts its delay clock.
    ///
    /// Returns a type-erased future: it is awaited inside
    /// [`Self::ensure_downloaded`], which the listing paths reach in turn, and
    /// the nested `async fn` types would otherwise recurse.
    fn delay_cleared_upstream<'a>(
        &'a self,
        repo: &'a Repository,
        applied: &'a AppliedDelay,
        lower_id: &'a str,
        version: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, RepoError>> + Send + 'a>>
    {
        Box::pin(async move {
            let confirmed = |rows: &[forge_db::model::ProxyCachedVersion]| {
                rows.iter()
                    .find(|r| r.version == version)
                    .map(|r| r.first_seen_at)
            };
            let first_seen = match confirmed(&self.cached_rows(repo.id, lower_id).await?) {
                Some(first_seen) => Some(first_seen),
                None => confirmed(&self.discover_versions(repo, lower_id).await?),
            };
            Ok(match first_seen {
                Some(at) => applied.cleared(at, self.db_now().await?),
                None => false,
            })
        })
    }

    /// Cache key of a remembered rejection of `(lower_id, version)`.
    fn rejection_key(repo: &Repository, lower_id: &str, version: &str) -> String {
        format!("{}/{lower_id}/{version}", Self::upstream_scope(repo))
    }

    /// Why a recent fetch of `(lower_id, version)` was rejected for its content
    /// (unparseable, mis-identified or oversized upstream bytes), if that is
    /// still remembered (for `not_found_ttl`).
    async fn recent_rejection(
        &self,
        repo: &Repository,
        lower_id: &str,
        version: &str,
    ) -> Option<String> {
        let ttl = Self::not_found_ttl(repo).to_std().ok()?;
        if ttl.is_zero() {
            return None;
        }
        let key = Self::rejection_key(repo, lower_id, version);
        // Lookup only: the factory never yields a value, so a miss caches nothing.
        self.cache
            .get_or_try_insert_with(NS_UPSTREAM_REJECTED, &key, ttl, || async { Err(()) })
            .await
            .ok()
    }

    /// Remember that the upstream bytes of `(lower_id, version)` were rejected
    /// for their content, so client retries within `not_found_ttl` fail fast
    /// instead of downloading the package again. Returns the error to surface.
    async fn reject(
        &self,
        repo: &Repository,
        lower_id: &str,
        version: &str,
        reason: String,
    ) -> RepoError {
        tracing::warn!(repo = %repo.name, id = %lower_id, %version, %reason, "rejected upstream package");
        if let Some(ttl) = Self::not_found_ttl(repo)
            .to_std()
            .ok()
            .filter(|ttl| !ttl.is_zero())
        {
            let key = Self::rejection_key(repo, lower_id, version);
            let remembered = reason.clone();
            let _ = self
                .cache
                .get_or_try_insert_with(NS_UPSTREAM_REJECTED, &key, ttl, || async move {
                    Ok::<_, ()>(remembered)
                })
                .await;
        }
        RepoError::BadUpstream(reason)
    }

    /// Resolve the locally-stored `.nupkg` location for a cached version.
    async fn local_nupkg(
        &self,
        repo_id: i64,
        lower_id: &str,
        version: &str,
    ) -> Result<Option<NupkgLocation>, RepoError> {
        let Some(comp) =
            component_dao::find_component(&self.pool, repo_id, lower_id, version).await?
        else {
            return Ok(None);
        };
        let Some(asset) =
            asset_dao::find_asset(&self.pool, comp.id, self.format.package_asset_path()).await?
        else {
            return Ok(None);
        };
        let Some(blob) = blob_dao::get_blob(&self.pool, &asset.blob_sha256).await? else {
            return Ok(None);
        };
        Ok(Some(NupkgLocation {
            blob_sha256: blob.sha256,
            blob_s3_key: blob.s3_key,
            size: asset.size,
            content_type: asset.content_type,
        }))
    }

    /// The manifest of a version cached before summaries were stored:
    /// summarized off the async workers and backfilled, so later reads skip
    /// the fetch. `(summary, None)` once summarized; `(None, manifest)` when
    /// it cannot be (the format layer then parses the bytes itself).
    async fn summarize_cached(
        &self,
        repo_id: i64,
        lower_id: &str,
        component_id: i64,
        version: &str,
    ) -> (Option<JsonValue>, Option<Vec<u8>>) {
        let bytes = self
            .local_nuspec(repo_id, lower_id, version)
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(error = %e, id = %lower_id, %version, "cached nuspec read failed");
                None
            });
        let Some(bytes) = bytes else {
            return (None, None);
        };
        let format = self.format.clone();
        let parse = bytes.clone();
        let summary = tokio::task::spawn_blocking(move || format.manifest_summary(&parse))
            .await
            .ok()
            .flatten();
        match summary {
            Some(summary) => {
                if let Err(e) =
                    component_dao::backfill_manifest_summary(&self.pool, component_id, &summary)
                        .await
                {
                    tracing::warn!(error = %e, component_id, "manifest summary backfill failed");
                }
                (Some(summary), None)
            }
            None => (None, Some(bytes)),
        }
    }

    /// The locally cached `.nuspec` of a downloaded version, if stored.
    async fn local_nuspec(
        &self,
        repo_id: i64,
        lower_id: &str,
        version: &str,
    ) -> Result<Option<Vec<u8>>, RepoError> {
        let Some(blobs) = &self.blobs else {
            return Ok(None);
        };
        let Some(comp) =
            component_dao::find_component(&self.pool, repo_id, lower_id, version).await?
        else {
            return Ok(None);
        };
        let Some(asset) =
            asset_dao::find_asset(&self.pool, comp.id, self.format.manifest_asset_path()).await?
        else {
            return Ok(None);
        };
        let Some(blob) = blob_dao::get_blob(&self.pool, &asset.blob_sha256).await? else {
            return Ok(None);
        };
        Ok(Some(blobs.fetch_all(&blob).await?))
    }

    /// The upstream's manifest of a known, not-yet-downloaded version
    /// ([`api::UpstreamOp::Manifest`]), without downloading the package.
    ///
    /// The upstream controls these bytes (and where its redirects lead), so
    /// the format serves a manifest only when it declares exactly
    /// `(lower_id, version)`. Anything else yields `None`, and the caller
    /// falls back to the package itself, whose identity is verified the same
    /// way.
    async fn upstream_manifest(
        &self,
        repo: &Repository,
        lower_id: &str,
        version: &str,
    ) -> Result<Option<Vec<u8>>, RepoError> {
        match self
            .converse_resolved(
                repo,
                api::UpstreamOp::Manifest(api::PackageRef {
                    id: lower_id.to_string(),
                    version: version.to_string(),
                }),
            )
            .await?
        {
            api::UpstreamAnswer::Manifest(manifest) => Ok(manifest),
            api::UpstreamAnswer::Failed(reason) => Err(RepoError::Storage(reason)),
            _ => Err(RepoError::Storage(
                "upstream protocol answered manifest with something else".into(),
            )),
        }
    }

    // ── Upstream metadata (M11) ──────────────────────────────────────────────

    /// The upstream's metadata of `wanted` versions of `lower_id`, keyed by
    /// normalized version ([`api::UpstreamOp::Metadata`], or
    /// [`api::UpstreamOp::Dating`] with creation times). Best effort and
    /// bounded by the format: an offline proxy and any upstream or protocol
    /// failure yield nothing, and the caller falls back to the listing's
    /// view (listed, no dependencies). Records the package id's upstream
    /// casing for search (best effort): the newest version's, the one the
    /// upstream shows, as the format reports it. Read
    /// [cached only](Self::cached_only), the metadata comes from the stored
    /// documents alone, and a document not stored is no failure to report.
    async fn upstream_metadata(
        &self,
        repo: &Repository,
        lower_id: &str,
        wanted: &[String],
        dating: bool,
    ) -> HashMap<String, api::VersionMetadata> {
        if (!repo.online && !self.cached_only) || wanted.is_empty() {
            return HashMap::new();
        }
        let unavailable = |reason: &dyn std::fmt::Display| {
            if self.cached_only {
                tracing::debug!(repo = %repo.name, id = %lower_id, %reason, "no stored upstream metadata; serving the listing's");
            } else {
                tracing::warn!(repo = %repo.name, id = %lower_id, %reason, "upstream metadata unavailable; serving the listing's");
            }
        };
        let versions = api::PackageVersions {
            id: lower_id.to_string(),
            versions: wanted.to_vec(),
        };
        let op = if dating {
            api::UpstreamOp::Dating(versions)
        } else {
            api::UpstreamOp::Metadata(versions)
        };
        let metadata = match Box::pin(self.converse_resolved(repo, op)).await {
            Ok(api::UpstreamAnswer::Metadata(metadata)) => metadata,
            Ok(api::UpstreamAnswer::Failed(reason)) => {
                unavailable(&reason);
                return HashMap::new();
            }
            Ok(_) => {
                tracing::warn!(repo = %repo.name, id = %lower_id, "upstream protocol answered metadata with something else");
                return HashMap::new();
            }
            Err(e) => {
                unavailable(&e);
                return HashMap::new();
            }
        };
        if let Some(original_id) = metadata
            .original_id
            .as_deref()
            .filter(|id| self.format.lower_id(id) == lower_id)
        {
            if let Err(e) =
                proxy_dao::record_original_id(&self.pool, repo.id, lower_id, original_id).await
            {
                tracing::warn!(repo = %repo.name, id = %lower_id, error = %e, "recording the upstream id casing failed");
            }
        }
        metadata
            .versions
            .into_iter()
            .map(|v| (v.version.clone(), v))
            .collect()
    }

    /// Search the locally known proxy corpus once, applying authorization
    /// before total-count calculation and client paging. Every per-version
    /// condition (listing state, package delay, not-found marker, prerelease,
    /// SemVer 2.0.0) runs in PostgreSQL, which returns only the matching ids;
    /// versions are loaded for the requested page alone, so an empty query
    /// over a large proxy cache does not load every cached version.
    /// With `enrich`, the returned page carries cached manifests
    /// ([`Self::enrich_hits`]). A group reads the two halves apart: the ids
    /// ([`Self::search_names`]), then the hits of its own page
    /// ([`Self::hits_of`]), which it enriches.
    async fn search_filtered(
        &self,
        repo: &str,
        params: &SearchParams,
        filter: &PackageFilter,
        enrich: bool,
    ) -> Result<SearchResult, RepoError> {
        let repo_row = self.proxy_repo(repo).await?;
        let bounds = self.listable_bounds(&repo_row).await?;
        let names = self
            .search_names(&repo_row, &bounds, params, filter)
            .await?;
        let total_hits = names.len();
        let page: Vec<String> = names
            .into_iter()
            .skip(params.skip.min(total_hits))
            .take(params.effective_take())
            .collect();
        let mut hits = self.hits_of(&repo_row, &bounds, params, &page).await?;
        if enrich {
            self.enrich_hits(repo_row.id, &mut hits).await;
        }
        Ok(SearchResult {
            total_hits,
            hits,
            failed_members: Vec::new(),
        })
    }

    /// The `listable` conditions of a cache search, as of now
    /// ([`ListableBounds`]).
    async fn listable_bounds(&self, repo_row: &Repository) -> Result<ListableBounds, RepoError> {
        let delay = self.package_delay(repo_row).await?;
        let now = self.db_now().await?;
        Ok(ListableBounds {
            now,
            seen_before: now - delay.shortest(),
            marked_after: now - Self::not_found_ttl(repo_row),
            delay,
        })
    }

    /// The ids (stored, lowercase) of every cached package a search for
    /// `params` finds, in byte order.
    async fn search_names(
        &self,
        repo_row: &Repository,
        bounds: &ListableBounds,
        params: &SearchParams,
        filter: &PackageFilter,
    ) -> Result<Vec<String>, RepoError> {
        let query = SearchQuery::parse(&params.q);
        let q = query.prefilter().unwrap_or("").to_string();
        // SemVer 2.0.0 for legacy clients: a `.` after a `-`. `version` is the
        // normalized form, which never holds build metadata, so a version whose
        // only SemVer 2.0.0 feature is `+metadata` is shown as its normalized
        // form, which those clients read (hosted filters `version_original`).
        //
        // A package's delay is its own (an override may apply), so SQL keeps
        // the versions past the shortest delay any package has, or released
        // early, and returns each id's earliest one: the id has a listable
        // version when that one is past the id's own delay, or one of them
        // was released.
        let rows = sqlx::query!(
            r#"
            SELECT v.name AS "name!",
                   MIN(v.first_seen_at) AS "earliest!",
                   bool_or(r.version IS NOT NULL) AS "released!"
            FROM proxy_cached_version v
            LEFT JOIN package_delay_release r
              ON r.repository_id = v.repository_id AND r.name = v.name AND r.version = v.version
            WHERE v.repository_id = $1 AND v.version <> '*' AND v.confirmed
              AND NOT v.upstream_missing
              AND v.listed AND ($2 = '' OR strpos(v.name, $2) > 0)
              AND (v.first_seen_at <= $3 OR r.version IS NOT NULL)
              AND NOT (v.not_found AND v.not_found_at IS NOT NULL AND v.not_found_at > $4)
              AND ($5 OR strpos(v.version, '-') = 0)
              AND ($6 OR v.version !~ '-.*[.]')
            GROUP BY v.name
            "#,
            repo_row.id,
            q,
            bounds.seen_before,
            bounds.marked_after,
            params.prerelease,
            params.include_semver2,
        )
        .fetch_all(&self.pool)
        .await?;
        let mut names: Vec<String> = rows
            .into_iter()
            .filter(|row| row.released || bounds.cleared(&row.name, row.earliest))
            .map(|row| row.name)
            .filter(|name| filter.allows(name) && query.matches(name))
            .collect();
        // Byte order, as hosted and group results are ordered (SQL orders by
        // the database collation, which may weigh punctuation differently).
        names.sort_unstable();
        Ok(names)
    }

    /// The unenriched search hits of `page` (ids [`Self::search_names`]
    /// returned for `params`), in its order: each id's listable versions and
    /// its casing. An id left without one is skipped.
    async fn hits_of(
        &self,
        repo_row: &Repository,
        bounds: &ListableBounds,
        params: &SearchParams,
        page: &[String],
    ) -> Result<Vec<SearchHit>, RepoError> {
        // As in `search_names`: SQL keeps the versions past the shortest
        // delay or released early, each id's own delay decides.
        let rows = sqlx::query!(
            r#"
            SELECT v.name, v.version, v.listed, v.first_seen_at,
                   (r.version IS NOT NULL) AS "released!"
            FROM proxy_cached_version v
            LEFT JOIN package_delay_release r
              ON r.repository_id = v.repository_id AND r.name = v.name AND r.version = v.version
            WHERE v.repository_id = $1 AND v.name = ANY($2::text[])
              AND v.version <> '*' AND v.confirmed AND NOT v.upstream_missing AND v.listed
              AND (v.first_seen_at <= $3 OR r.version IS NOT NULL)
              AND NOT (v.not_found AND v.not_found_at IS NOT NULL AND v.not_found_at > $4)
              AND ($5 OR strpos(v.version, '-') = 0)
              AND ($6 OR v.version !~ '-.*[.]')
            "#,
            repo_row.id,
            page,
            bounds.seen_before,
            bounds.marked_after,
            params.prerelease,
            params.include_semver2,
        )
        .fetch_all(&self.pool)
        .await?;
        let mut by_id: HashMap<String, Vec<VersionEntry>> = HashMap::new();
        for r in rows {
            if !r.released && !bounds.cleared(&r.name, r.first_seen_at) {
                continue;
            }
            by_id.entry(r.name.clone()).or_default().push(VersionEntry {
                original_id: r.name,
                version: r.version.clone(),
                version_original: r.version,
                listed: r.listed,
            });
        }

        // The id as the package spells it (rows hold the lowercased one).
        let original_ids: HashMap<String, String> =
            proxy_dao::original_ids(&self.pool, repo_row.id, page)
                .await?
                .into_iter()
                .collect();
        let mut hits: Vec<SearchHit> = Vec::with_capacity(page.len());
        for name in page {
            let Some(mut versions) = by_id.remove(name) else {
                // Changed between the two queries.
                continue;
            };
            versions.sort_by(|a, b| self.format.compare_versions(&a.version, &b.version));
            let original_id = original_ids
                .get(name)
                .cloned()
                .unwrap_or_else(|| name.clone());
            for v in &mut versions {
                v.original_id.clone_from(&original_id);
            }
            let latest = versions.last().expect("non-empty versions");
            hits.push(SearchHit {
                original_id: latest.original_id.clone(),
                latest_version: latest.version.clone(),
                versions,
                ..Default::default()
            });
        }
        Ok(hits)
    }

    /// Attach each hit's latest manifest. Manifests are known for cached
    /// packages only (no upstream fan-out per search hit); the local reads run
    /// with bounded concurrency, and a failed read leaves that hit without one.
    async fn enrich_hits(&self, repo_id: i64, hits: &mut [SearchHit]) {
        use futures_util::StreamExt;
        // A hit from the upstream's search carries its metadata already.
        let wanted: Vec<Option<(String, String)>> = hits
            .iter()
            .map(|hit| {
                hit.manifest_summary.is_none().then(|| {
                    (
                        self.format.lower_id(&hit.original_id),
                        hit.latest_version.clone(),
                    )
                })
            })
            .collect();
        let manifests: Vec<Option<Vec<u8>>> = futures_util::stream::iter(wanted)
            .map(|wanted| async move {
                let (id, version) = wanted?;
                self.local_nuspec(repo_id, &id, &version)
                    .await
                    .unwrap_or_else(|e| {
                        tracing::warn!(error = %e, "search: manifest fetch failed");
                        None
                    })
            })
            .buffered(SEARCH_ENRICH_CONCURRENCY)
            .collect()
            .await;
        for (hit, manifest) in hits.iter_mut().zip(manifests) {
            hit.nuspec_bytes = manifest;
        }
    }

    /// The registration entries of `id`: every listable version, or only
    /// those in `only` (normalized). The upstream's metadata is asked for the
    /// versions returned only, so a registration page or leaf reads just the
    /// upstream documents covering its own versions; `dated` asks it for
    /// their publish times too ([`api::UpstreamOp::Dating`]).
    async fn registration_of(
        &self,
        repo: &str,
        id: &str,
        only: Option<&[String]>,
        dated: bool,
    ) -> Result<Vec<RegistrationEntry>, RepoError> {
        let repo_row = self.proxy_repo(repo).await?;
        let Some(lower) = self.upstream_id(id) else {
            return Ok(Vec::new());
        };

        if self.negative_cached(&repo_row, &lower, "*").await? {
            return Ok(Vec::new());
        }

        let rows = self.discover_versions(&repo_row, &lower).await?;
        let gate = self.package_gate(&repo_row, &lower).await?;
        let now = self.db_now().await?;
        let mut visible: Vec<forge_db::model::ProxyCachedVersion> = rows
            .into_iter()
            .filter(|r| Self::listable(&repo_row, &gate, r, now))
            .filter(|r| {
                only.is_none_or(|only| only.iter().any(|v| v.eq_ignore_ascii_case(&r.version)))
            })
            .collect();
        visible.sort_by(|a, b| self.format.compare_versions(&a.version, &b.version));

        let wanted: Vec<String> = visible.iter().map(|r| r.version.clone()).collect();
        let upstream = self
            .upstream_metadata(&repo_row, &lower, &wanted, dated)
            .await;

        // Persist the upstream listing state so the flat index and search
        // report it too (best effort).
        let (changed, listed): (Vec<String>, Vec<bool>) = visible
            .iter()
            .filter_map(|r| {
                let leaf = upstream.get(&r.version)?;
                (leaf.listed != r.listed).then(|| (r.version.clone(), leaf.listed))
            })
            .unzip();
        if let Err(e) =
            proxy_dao::set_listed(&self.pool, repo_row.id, &lower, &changed, &listed).await
        {
            tracing::warn!(repo = %repo_row.name, id = %lower, error = %e, "persisting upstream listing state failed");
        }

        // packageHash + the stored manifest are known only for downloaded
        // versions: one query for all of them, with the manifest summary
        // stored at download. A version cached before summaries were stored
        // has its manifest read once (bounded concurrency) and backfilled.
        let rows = match only {
            None => {
                component_dao::list_registration_rows(
                    &self.pool,
                    repo_row.id,
                    &lower,
                    self.format.package_asset_path(),
                )
                .await?
            }
            Some(_) => {
                component_dao::list_registration_rows_for_versions(
                    &self.pool,
                    repo_row.id,
                    &lower,
                    &wanted,
                    self.format.package_asset_path(),
                )
                .await?
            }
        };
        let mut cached: HashMap<String, component_dao::RegistrationRow> = rows
            .into_iter()
            .map(|row| (row.version.clone(), row))
            .collect();
        let unsummarized: Vec<(i64, String)> = visible
            .iter()
            .filter(|r| r.downloaded)
            .filter_map(|r| cached.get(&r.version))
            .filter(|row| row.manifest_summary.is_none())
            .map(|row| (row.id, row.version.clone()))
            .collect();
        let mut manifests: HashMap<String, (Option<JsonValue>, Option<Vec<u8>>)> = {
            use futures_util::StreamExt;
            let (repo_id, name) = (repo_row.id, lower.as_str());
            futures_util::stream::iter(unsummarized)
                .map(|(component_id, version)| async move {
                    let manifest = self
                        .summarize_cached(repo_id, name, component_id, &version)
                        .await;
                    (version, manifest)
                })
                .buffered(8)
                .collect::<HashMap<_, _>>()
                .await
        };

        let mut out = Vec::with_capacity(visible.len());
        for r in visible {
            let leaf = upstream.get(&r.version);
            let (hash, sha256, size, summary, local, version_original) =
                match cached.remove(&r.version) {
                    Some(row) if r.downloaded => {
                        let (summary, local) = match row.manifest_summary {
                            Some(summary) => (Some(summary), None),
                            None => manifests.remove(&r.version).unwrap_or_default(),
                        };
                        (
                            row.package_hash_sha512_base64,
                            row.package_sha256,
                            row.package_size,
                            summary,
                            local,
                            Some(row.version_original),
                        )
                    }
                    _ => (None, None, None, None, None, None),
                };
            let original_id = leaf
                .and_then(|l| l.original_id.clone())
                .unwrap_or_else(|| r.name.clone());
            // Not downloaded (or its manifest unreadable): the manifest is
            // known only from the upstream's metadata.
            let summary = match (summary, &local) {
                (None, None) => leaf
                    .and_then(|l| l.summary.as_deref())
                    .and_then(|summary| serde_json::from_str(summary).ok()),
                (summary, _) => summary,
            };
            out.push(RegistrationEntry {
                original_id,
                version: r.version.clone(),
                version_original: version_original.unwrap_or_else(|| r.version.clone()),
                listed: leaf.map_or(r.listed, |l| l.listed),
                package_hash_sha512_base64: hash,
                package_sha256: sha256,
                package_size: size,
                nuspec_bytes: local,
                manifest_summary: summary,
                // Only the upstream knows the publish time (the cache time
                // would be misleading).
                published: leaf.and_then(|l| rfc3339(l.published.as_deref())),
                // A proxy's deprecations are its upstream's, in the summary.
                deprecation: None,
            });
        }
        Ok(out)
    }

    /// Date the package delay of `lower_id`'s versions still inside it from
    /// when the upstream created them, instead of from their first sighting
    /// here. The delay quarantines *new releases*: without this, a version
    /// published years ago but first seen now (every version of a package
    /// this proxy has not served before, all of them on a fresh install) was
    /// hidden for the whole delay.
    ///
    /// The creation times are the format's ([`api::UpstreamOp::Dating`]; for
    /// NuGet, a listed version's registration `published` time, an unlisted
    /// one's catalog `created` time, as nuget.org reports unlisted versions as
    /// published in 1900). Only a plausible time counts (not before 2010, not
    /// in the future), and it only ever moves the clock back. Best effort:
    /// when the upstream cannot say, the first sighting stands.
    async fn date_delay_from_upstream(
        &self,
        repo: &Repository,
        applied: &AppliedDelay,
        lower_id: &str,
    ) {
        let result: Result<(), RepoError> = async {
            let now = self.db_now().await?;
            let pending: Vec<forge_db::model::ProxyCachedVersion> = self
                .cached_rows(repo.id, lower_id)
                .await?
                .into_iter()
                .filter(|r| !applied.cleared(r.first_seen_at, now))
                .collect();
            if pending.is_empty() {
                return Ok(());
            }
            let wanted: Vec<String> = pending.iter().map(|r| r.version.clone()).collect();
            let metadata = self.upstream_metadata(repo, lower_id, &wanted, true).await;
            let plausible = |at: &DateTime<Utc>| *at >= min_trusted_publish_time() && *at <= now;
            let (versions, created): (Vec<String>, Vec<DateTime<Utc>>) = pending
                .iter()
                .filter_map(|r| {
                    let at = metadata
                        .get(&r.version)
                        .and_then(|m| rfc3339(m.created.as_deref()))
                        .filter(plausible)?;
                    (at < r.first_seen_at).then(|| (r.version.clone(), at))
                })
                .unzip();
            proxy_dao::backdate_first_seen(&self.pool, repo.id, lower_id, &versions, &created)
                .await?;
            Ok(())
        }
        .await;
        if let Err(e) = result {
            tracing::warn!(repo = %repo.name, id = %lower_id, error = %e, "dating the package delay from the upstream failed");
        }
    }
}

/// An RFC 3339 time the upstream reported, if it parses.
fn rfc3339(raw: Option<&str>) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw?)
        .ok()
        .map(|at| at.with_timezone(&Utc))
}

/// Concurrent local manifest reads while enriching one proxy search page.
const SEARCH_ENRICH_CONCURRENCY: usize = 8;

#[async_trait]
impl RepoReadOps for ProxyRepo {
    /// The upstream's tags ([`api::UpstreamOp::Tags`], read through the
    /// fetch cache for the metadata TTL), kept in `package_tag`: what was
    /// last read is served while the proxy is offline or the upstream
    /// fails.
    async fn tags(
        &self,
        repo: &str,
        id: &str,
    ) -> Result<std::collections::BTreeMap<String, String>, RepoError> {
        let repo_row = self.proxy_repo(repo).await?;
        let Some(lower) = self.upstream_id(id) else {
            return Ok(std::collections::BTreeMap::new());
        };
        // A package the upstream does not know has no tags either.
        if self.negative_cached(&repo_row, &lower, "*").await? {
            return Ok(std::collections::BTreeMap::new());
        }
        if repo_row.online {
            match self
                .converse_resolved(&repo_row, api::UpstreamOp::Tags(lower.clone()))
                .await
            {
                Ok(api::UpstreamAnswer::Tags(Some(tags))) => {
                    let tags: std::collections::BTreeMap<String, String> = tags
                        .into_iter()
                        .filter_map(|tag| {
                            let version = self.format.normalize_version(&tag.version).ok()?;
                            Some((tag.name, version))
                        })
                        .collect();
                    let mut tx = forge_db::begin(&self.pool).await?;
                    forge_db::tag_dao::replace_tags(&mut tx, repo_row.id, &lower, &tags).await?;
                    tx.commit().await?;
                    return Ok(tags);
                }
                Ok(api::UpstreamAnswer::Tags(None)) => return Ok(std::collections::BTreeMap::new()),
                Ok(api::UpstreamAnswer::Failed(reason)) => {
                    tracing::warn!(repo = %repo_row.name, id = %lower, %reason, "upstream tags unavailable; serving the last read");
                }
                Ok(_) => {
                    tracing::warn!(repo = %repo_row.name, id = %lower, "upstream protocol answered tags with something else");
                }
                Err(e) => {
                    tracing::warn!(repo = %repo_row.name, id = %lower, error = %e, "upstream tags unavailable; serving the last read");
                }
            }
        }
        Ok(forge_db::tag_dao::tags(&self.pool, repo_row.id, &lower).await?)
    }

    async fn list_versions(&self, repo: &str, id: &str) -> Result<Vec<VersionEntry>, RepoError> {
        let repo_row = self.proxy_repo(repo).await?;
        let Some(lower) = self.upstream_id(id) else {
            return Ok(Vec::new());
        };

        // Honor a still-valid genuine-404 negative cache for the whole id.
        if self.negative_cached(&repo_row, &lower, "*").await? {
            return Ok(Vec::new());
        }

        let rows = self.discover_versions(&repo_row, &lower).await?;
        let gate = self.package_gate(&repo_row, &lower).await?;
        let now = self.db_now().await?;
        let mut versions: Vec<VersionEntry> = rows
            .into_iter()
            .filter(|r| Self::listable(&repo_row, &gate, r, now))
            .map(|r| VersionEntry {
                original_id: r.name.clone(),
                version: r.version.clone(),
                version_original: r.version.clone(),
                listed: r.listed,
            })
            .collect();
        versions.sort_by(|a, b| self.format.compare_versions(&a.version, &b.version));
        Ok(versions)
    }

    async fn resolve_nupkg(
        &self,
        repo: &str,
        id: &str,
        version: &str,
    ) -> Result<Option<NupkgLocation>, RepoError> {
        let repo_row = self.proxy_repo(repo).await?;
        let Some(lower) = self.upstream_id(id) else {
            return Ok(None);
        };
        let norm = self
            .format
            .normalize_version(version)
            .map_err(|e| RepoError::Storage(format!("normalize version: {e}")))?;
        let loc = Box::pin(self.ensure_downloaded(&repo_row, &lower, &norm)).await?;
        if loc.is_some() {
            // Download tracking: a served cached `.nupkg` is a pull. Stamp
            // `proxy_cached_version.last_downloaded_at` (drives the proxy "not
            // pulled in X days" eviction) + mirror onto the parallel
            // component/asset. Best-effort, counted in memory and written in a
            // batch — never blocks or fails the download.
            self.downloads.count_proxy(repo_row.id, &lower, &norm);
        }
        Ok(loc)
    }

    /// Like [`Self::resolve_nupkg`] (the package is cached on first sight), but
    /// a `HEAD` is not a pull: nothing is stamped.
    async fn resolve_nupkg_head(
        &self,
        repo: &str,
        id: &str,
        version: &str,
    ) -> Result<Option<NupkgLocation>, RepoError> {
        let repo_row = self.proxy_repo(repo).await?;
        let Some(lower) = self.upstream_id(id) else {
            return Ok(None);
        };
        let norm = self
            .format
            .normalize_version(version)
            .map_err(|e| RepoError::Storage(format!("normalize version: {e}")))?;
        Box::pin(self.ensure_downloaded(&repo_row, &lower, &norm)).await
    }

    /// Serve the manifest of a proxied version: the locally stored `.nuspec`
    /// once the package is cached, otherwise the upstream's flat-container
    /// `.nuspec` (without downloading the whole package). Delay-gated and
    /// negative-cached exactly like the version listing.
    async fn resolve_nuspec(
        &self,
        repo: &str,
        id: &str,
        version: &str,
    ) -> Result<Option<Vec<u8>>, RepoError> {
        let repo_row = self.proxy_repo(repo).await?;
        let Some(lower) = self.upstream_id(id) else {
            return Ok(None);
        };
        let Ok(norm) = self.format.normalize_version(version) else {
            return Ok(None);
        };

        if let Some(row) =
            proxy_dao::get_cached_version(&self.pool, repo_row.id, &lower, &norm).await?
        {
            let applied = self.package_delay(&repo_row).await?.for_package(&lower);
            let now = self.db_now().await?;
            if !row.not_found
                && !self
                    .version_cleared(&repo_row, &applied, &lower, &norm, row.first_seen_at, now)
                    .await?
            {
                return Ok(None);
            }
            if row.downloaded {
                if let Some(bytes) = self.local_nuspec(repo_row.id, &lower, &norm).await? {
                    return Ok(Some(bytes));
                }
            }
        }

        if self.negative_cached(&repo_row, &lower, "*").await? {
            return Ok(None);
        }
        // The version must be known upstream (and past its delay window).
        let rows = Box::pin(self.discover_versions(&repo_row, &lower)).await?;
        let gate = self.package_gate(&repo_row, &lower).await?;
        let now = self.db_now().await?;
        let known = rows
            .into_iter()
            .any(|r| r.version == norm && Self::listable(&repo_row, &gate, &r, now));
        if !known {
            return Ok(None);
        }
        if self.cached_only {
            // The upstream's manifest as it is stored, when a client's
            // request fetched it; nothing is downloaded.
            return Ok(Box::pin(self.upstream_manifest(&repo_row, &lower, &norm))
                .await
                .unwrap_or_else(|e| {
                    tracing::debug!(repo = %repo_row.name, id = %lower, version = %norm, error = %e, "no stored upstream manifest");
                    None
                }));
        }
        if repo_row.online {
            if let Some(bytes) = Box::pin(self.upstream_manifest(&repo_row, &lower, &norm)).await? {
                return Ok(Some(bytes));
            }
        }
        // Upstream serves no manifest (or we are offline): fall back to the
        // package itself, which also caches the manifest locally.
        if Box::pin(self.ensure_downloaded(&repo_row, &lower, &norm))
            .await?
            .is_some()
        {
            return self.local_nuspec(repo_row.id, &lower, &norm).await;
        }
        Ok(None)
    }

    /// Registration entries of the listable versions. `listed`, `published`
    /// and — for versions not downloaded yet — the manifest summary come
    /// from the upstream's metadata when it has any
    /// ([`Self::upstream_metadata`]). A downloaded version serves its stored
    /// manifest and package hash.
    async fn registration(
        &self,
        repo: &str,
        id: &str,
    ) -> Result<Vec<RegistrationEntry>, RepoError> {
        self.registration_of(repo, id, None, false).await
    }

    async fn dated_registration(
        &self,
        repo: &str,
        id: &str,
    ) -> Result<Vec<RegistrationEntry>, RepoError> {
        self.registration_of(repo, id, None, true).await
    }

    async fn registration_versions(&self, repo: &str, id: &str) -> Result<Vec<String>, RepoError> {
        // The listing alone: an index that does not inline its leaves needs
        // no upstream registration.
        let repo_row = self.proxy_repo(repo).await?;
        let Some(lower) = self.upstream_id(id) else {
            return Ok(Vec::new());
        };
        if self.negative_cached(&repo_row, &lower, "*").await? {
            return Ok(Vec::new());
        }
        let rows = self.discover_versions(&repo_row, &lower).await?;
        let gate = self.package_gate(&repo_row, &lower).await?;
        let now = self.db_now().await?;
        let mut versions: Vec<String> = rows
            .into_iter()
            .filter(|r| Self::listable(&repo_row, &gate, r, now))
            .map(|r| r.version)
            .collect();
        versions.sort_by(|a, b| self.format.compare_versions(a, b));
        Ok(versions)
    }

    async fn registration_entries(
        &self,
        repo: &str,
        id: &str,
        versions: &[String],
    ) -> Result<Vec<RegistrationEntry>, RepoError> {
        self.registration_of(repo, id, Some(versions), false).await
    }

    async fn registration_entry(
        &self,
        repo: &str,
        id: &str,
        version: &str,
    ) -> Result<Option<RegistrationEntry>, RepoError> {
        Ok(self
            .registration_of(repo, id, Some(&[version.to_string()]), false)
            .await?
            .into_iter()
            .next())
    }

    async fn search(&self, repo: &str, params: &SearchParams) -> Result<SearchResult, RepoError> {
        self.search_through_upstream(repo, params, &PackageFilter::AllowAll, true)
            .await
    }

    async fn search_with_package_filter(
        &self,
        repo: &str,
        params: &SearchParams,
        filter: &PackageFilter,
    ) -> Result<SearchResult, RepoError> {
        self.search_through_upstream(repo, params, filter, true)
            .await
    }

    async fn search_unenriched(
        &self,
        repo: &str,
        params: &SearchParams,
        filter: &PackageFilter,
    ) -> Result<SearchResult, RepoError> {
        self.search_through_upstream(repo, params, filter, false)
            .await
    }

    async fn enrich_search_hits(
        &self,
        repo: &str,
        hits: &mut [SearchHit],
    ) -> Result<(), RepoError> {
        if hits.is_empty() {
            return Ok(());
        }
        let repo_row = self.proxy_repo(repo).await?;
        self.enrich_hits(repo_row.id, hits).await;
        Ok(())
    }

    /// The cached packages' ids: a group asks a proxy for them only where it
    /// searches the cache (without the upstream, or while offline).
    async fn search_ids(
        &self,
        repo: &str,
        params: &SearchParams,
        filter: &PackageFilter,
    ) -> Result<Vec<String>, RepoError> {
        let repo_row = self.proxy_repo(repo).await?;
        let bounds = self.listable_bounds(&repo_row).await?;
        self.search_names(&repo_row, &bounds, params, filter).await
    }

    async fn search_hits(
        &self,
        repo: &str,
        params: &SearchParams,
        ids: &[String],
    ) -> Result<Vec<SearchHit>, RepoError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let repo_row = self.proxy_repo(repo).await?;
        let bounds = self.listable_bounds(&repo_row).await?;
        self.hits_of(&repo_row, &bounds, params, ids).await
    }
}

/// The `listable` conditions of a search of a proxy's cache as bounds, taken
/// at one instant (`now`): a version is listed once it is past its package's
/// delay ([`ListableBounds::cleared`]) or was released from it early, unless
/// a not-found marker set after `marked_after` (younger than the TTL) hides
/// it. No version first seen after `seen_before` (inside the shortest delay
/// any package has) is past its package's delay.
struct ListableBounds {
    now: DateTime<Utc>,
    seen_before: DateTime<Utc>,
    marked_after: DateTime<Utc>,
    delay: Arc<PackageDelay>,
}

impl ListableBounds {
    /// Whether a version of package `name` first seen at `first_seen_at`
    /// is past the package's delay.
    fn cleared(&self, name: &str, first_seen_at: DateTime<Utc>) -> bool {
        self.delay
            .for_package(name)
            .cleared(first_seen_at, self.now)
    }
}

/// One page of an upstream's search results, reduced to what a search hit
/// renders.
#[derive(Debug, Clone)]
struct UpstreamSearchPage {
    /// The upstream's total hit count.
    total_hits: usize,
    hits: Vec<UpstreamSearchHit>,
}

/// One package of an [`UpstreamSearchPage`].
#[derive(Debug, Clone)]
struct UpstreamSearchHit {
    /// Package id as the upstream spells it.
    id: String,
    /// The versions the upstream lists, normalized, ascending.
    versions: Vec<String>,
    /// A manifest summary of the latest version, as the upstream reports it.
    summary: Option<JsonValue>,
    total_downloads: Option<i64>,
}

impl ProxyRepo {
    /// Search `repo` through the upstream's `SearchQueryService` when the
    /// caller allows it ([`SearchParams::include_upstream`]), the proxy is
    /// online and the upstream advertises one; otherwise, and when the
    /// upstream search fails (and for [`UPSTREAM_SEARCH_BACKOFF`] after an outage),
    /// search the cached packages ([`Self::search_filtered`]).
    async fn search_through_upstream(
        &self,
        repo: &str,
        params: &SearchParams,
        filter: &PackageFilter,
        enrich: bool,
    ) -> Result<SearchResult, RepoError> {
        let repo_row = self.proxy_repo(repo).await?;
        if params.include_upstream
            && repo_row.online
            && !matches!(filter, PackageFilter::DenyAll)
            && !self.upstream_search_failed(&repo_row).await
        {
            match self.upstream_search(&repo_row, params).await {
                Ok(Some(page)) => {
                    return self
                        .upstream_search_result(&repo_row, params, filter, page)
                        .await;
                }
                Ok(None) => {}
                Err(RepoError::Upstream(e)) => {
                    tracing::warn!(repo = %repo_row.name, error = %e, "upstream search failed; searching the cached packages for a minute");
                    let _ = self
                        .cache
                        .get_or_try_insert_local(
                            NS_UPSTREAM_SEARCH_FAILED,
                            &Self::upstream_scope(&repo_row),
                            UPSTREAM_SEARCH_BACKOFF,
                            || async { Ok::<_, ()>(true) },
                        )
                        .await;
                }
                Err(e) => {
                    tracing::warn!(repo = %repo_row.name, error = %e, "upstream search failed; searching the cached packages");
                }
            }
        }
        self.search_filtered(repo, params, filter, enrich).await
    }

    /// Whether `repo`'s upstream search failed within the last
    /// [`UPSTREAM_SEARCH_BACKOFF`].
    async fn upstream_search_failed(&self, repo: &Repository) -> bool {
        // Lookup only: the factory never yields a value, so a miss caches
        // nothing.
        self.cache
            .get_or_try_insert_local(
                NS_UPSTREAM_SEARCH_FAILED,
                &Self::upstream_scope(repo),
                UPSTREAM_SEARCH_BACKOFF,
                || async { Err::<bool, ()>(()) },
            )
            .await
            .is_ok()
    }

    /// One page of the upstream's search results for `params`
    /// ([`api::UpstreamOp::Search`]; its documents are cached for the
    /// metadata TTL). `None` when the upstream offers no search. A hit
    /// without a well-formed id (ids end up in Forge's URLs) is dropped, and
    /// the upstream's total reduced by it.
    async fn upstream_search(
        &self,
        repo: &Repository,
        params: &SearchParams,
    ) -> Result<Option<UpstreamSearchPage>, RepoError> {
        // As much of `q` as a local search honors.
        let mut q_end = params.q.len().min(SearchQuery::MAX_QUERY_BYTES);
        while !params.q.is_char_boundary(q_end) {
            q_end -= 1;
        }
        let query = api::SearchQuery {
            text: params.q[..q_end].to_string(),
            skip: u32::try_from(params.skip).unwrap_or(u32::MAX),
            take: u32::try_from(params.effective_take()).unwrap_or(u32::MAX),
            prerelease: params.prerelease,
            semver2: params.include_semver2,
            upstream: true,
        };
        let page = match self
            .converse_resolved(repo, api::UpstreamOp::Search(query))
            .await?
        {
            api::UpstreamAnswer::Search(Some(page)) => page,
            api::UpstreamAnswer::Search(None) => return Ok(None),
            api::UpstreamAnswer::Failed(reason) => return Err(RepoError::Storage(reason)),
            _ => {
                return Err(RepoError::Storage(
                    "upstream protocol answered search with something else".into(),
                ))
            }
        };
        let returned = page.hits.len().min(params.effective_take());
        let hits: Vec<UpstreamSearchHit> = page
            .hits
            .into_iter()
            .take(params.effective_take())
            .filter(|hit| {
                self.format
                    .validate_id(&self.format.lower_id(&hit.id))
                    .is_ok()
            })
            .map(|hit| UpstreamSearchHit {
                id: hit.id,
                versions: hit.versions,
                summary: hit
                    .summary
                    .as_deref()
                    .and_then(|summary| serde_json::from_str(summary).ok()),
                total_downloads: hit.total_downloads.and_then(|n| i64::try_from(n).ok()),
            })
            .collect();
        let total_hits = usize::try_from(page.total)
            .unwrap_or(usize::MAX)
            .saturating_sub(returned.saturating_sub(hits.len()))
            .max(params.skip.saturating_add(hits.len()));
        Ok(Some(UpstreamSearchPage { total_hits, hits }))
    }

    /// The search result for an upstream `page`, with the caller's package
    /// filter, the prerelease and SemVer 2.0.0 filters, and the proxy's own
    /// state of each version applied:
    ///
    /// * a version, or an id, under a live not-found marker is hidden;
    /// * with a package delay (the package's own, see
    ///   [`PackageDelay::for_package`]), a version is shown only once the
    ///   proxy has recorded it and it has cleared the delay, or once an
    ///   administrator released it early. An upstream search names no
    ///   publish times, so a version the proxy has not seen yet counts as
    ///   inside the window.
    ///
    /// An id left without versions is dropped, and the upstream's total is
    /// reduced by the ids dropped from this page; for a caller whose filter
    /// hides packages, the total is what it sees instead.
    async fn upstream_search_result(
        &self,
        repo: &Repository,
        params: &SearchParams,
        filter: &PackageFilter,
        page: UpstreamSearchPage,
    ) -> Result<SearchResult, RepoError> {
        let returned = page.hits.len();
        let hits: Vec<UpstreamSearchHit> = page
            .hits
            .into_iter()
            .filter(|hit| filter.allows(&hit.id))
            .collect();
        let names: Vec<String> = hits
            .iter()
            .map(|hit| self.format.lower_id(&hit.id))
            .collect();
        let rows = sqlx::query!(
            r#"
            SELECT name, version, confirmed, first_seen_at, not_found, not_found_at
            FROM proxy_cached_version
            WHERE repository_id = $1 AND name = ANY($2::text[])
            "#,
            repo.id,
            &names,
        )
        .fetch_all(&self.pool)
        .await?;
        let delay = self.package_delay(repo).await?;
        let now = self.db_now().await?;
        let not_found_ttl = Self::not_found_ttl(repo);
        // `(name, version)` under a live marker; version `*` marks the id.
        let mut marked: HashSet<(String, String)> = HashSet::new();
        // `(name, version)` recorded and past its package's delay, or
        // released from it early (recorded or not).
        let mut cleared: HashSet<(String, String)> = HashSet::new();
        for row in rows {
            if row.not_found && row.not_found_at.is_some_and(|at| now - at < not_found_ttl) {
                marked.insert((row.name.clone(), row.version.clone()));
            }
            if row.confirmed && delay.for_package(&row.name).cleared(row.first_seen_at, now) {
                cleared.insert((row.name, row.version));
            }
        }
        if delay.is_active() {
            cleared.extend(
                forge_db::delay_release_dao::released_of_packages(&self.pool, repo.id, &names)
                    .await?,
            );
        }

        let mut out: Vec<SearchHit> = Vec::with_capacity(hits.len());
        for (hit, name) in hits.into_iter().zip(names) {
            if marked.contains(&(name.clone(), "*".to_string())) {
                continue;
            }
            let delayed = delay.for_package(&name).delay_seconds > 0;
            let versions: Vec<VersionEntry> = hit
                .versions
                .into_iter()
                .filter(|v| params.prerelease || !v.contains('-'))
                .filter(|v| params.include_semver2 || !crate::repo::is_semver2(v))
                .filter(|v| {
                    let key = (name.clone(), v.clone());
                    !marked.contains(&key) && (!delayed || cleared.contains(&key))
                })
                .map(|version| VersionEntry {
                    original_id: hit.id.clone(),
                    version_original: version.clone(),
                    version,
                    listed: true,
                })
                .collect();
            let Some(latest) = versions.last() else {
                continue;
            };
            out.push(SearchHit {
                original_id: hit.id.clone(),
                latest_version: latest.version.clone(),
                versions,
                nuspec_bytes: None,
                manifest_summary: hit.summary,
                total_downloads: hit.total_downloads,
                member: None,
            });
        }
        // The upstream's total counts the packages the caller's filter hides
        // as well: a caller who may see only some is told only what it sees,
        // plus one while the upstream's page was full (so paging goes on).
        let total_hits = if matches!(filter, PackageFilter::AllowAll) {
            page.total_hits.saturating_sub(returned - out.len())
        } else {
            let more = params.take > 0 && returned >= params.take;
            params.skip + out.len() + usize::from(more)
        };
        Ok(SearchResult {
            total_hits,
            hits: out,
            failed_members: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #601: a cached document is cached as base64, as it was, and its size
    /// is read from that without decoding it.
    #[test]
    fn a_cached_document_tells_its_size_undecoded() {
        for len in [0usize, 1, 2, 3, 4, 1000, 1001, 1002] {
            let body: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
            let cached = CachedFetch::Found {
                body: body.clone(),
                named: vec![Origin::of("https://example.test/a").unwrap()],
            };
            let json = serde_json::to_value(&cached).unwrap();
            assert_eq!(
                json["Found"]["body"],
                base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &body)
            );
            let json = serde_json::to_vec(&cached).unwrap();
            match serde_json::from_slice(&json).unwrap() {
                CachedFetchSize::Found { body: size, .. } => assert_eq!(size.0, len as u64),
                _ => panic!("a document"),
            }
            match serde_json::from_slice(&json).unwrap() {
                CachedFetch::Found { body: read, named } => {
                    assert_eq!(read, body);
                    assert_eq!(named.len(), 1);
                }
                _ => panic!("a document"),
            }
        }
        for other in [
            CachedFetch::NotFound,
            CachedFetch::TooLarge {
                reason: "too large".into(),
            },
        ] {
            let json = serde_json::to_vec(&other).unwrap();
            assert!(!matches!(
                serde_json::from_slice(&json).unwrap(),
                CachedFetchSize::Found { .. }
            ));
        }
    }

    /// #601: a document's bytes are had from its conversation's budget at
    /// once or not at all, and come back when the document is let go.
    #[test]
    fn a_conversation_reserves_its_documents_bytes_or_fails() {
        let budget = ConversationBudget::new(100, "nuget", "proxy", UrlRedactor::default());
        assert_eq!(budget.left(), 400);
        let kept = budget.reserve("a", 250).ok().unwrap();
        assert_eq!(budget.left(), 150);
        // Read, it is not the size announced.
        let kept = kept.read(260);
        assert_eq!(budget.left(), 140);
        let fits = budget.reserve("b", 140).ok().unwrap();
        assert_eq!(budget.left(), 0);
        assert!(!budget.exhausted());

        let Err(failure) = budget.reserve("c", 1) else {
            panic!("no byte is left");
        };
        assert!(budget.exhausted());
        assert!(budget.is_over(&failure));
        assert!(failure.reason.contains("would exceed 400 bytes"));
        let other = ConversationBudget::new(100, "nuget", "proxy", UrlRedactor::default());
        assert!(!other.is_over(&failure), "another conversation's failure");

        drop(fits);
        assert_eq!(budget.left(), 140);
        drop(kept);
        assert_eq!(budget.left(), 400);
    }

    /// #601: a conversation encodes at most one `max_metadata_bytes` of
    /// documents for the cache at a time. A document that waits for that
    /// has its bytes reserved, and waits for nothing else.
    #[tokio::test]
    async fn a_conversation_encodes_one_document_of_the_limit_at_a_time() {
        let budget = ConversationBudget::new(64 * 1024, "nuget", "proxy", UrlRedactor::default());
        let first = budget.reserve_to_encode("a", 40 * 1024).await.ok().unwrap();
        // A small one beside it, not a second large one.
        let small = budget.reserve_to_encode("b", 24 * 1024).await.ok().unwrap();
        let waiting = tokio::spawn({
            let budget = budget.clone();
            async move { budget.reserve_to_encode("c", 64 * 1024).await.ok().unwrap() }
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!waiting.is_finished());
        assert_eq!(
            budget.left(),
            128 * 1024,
            "its bytes are reserved meanwhile"
        );
        // Read and cached, they are encoded no longer.
        let (_first, _small) = (first.read(40 * 1024), small.read(24 * 1024));
        let third = waiting.await.unwrap();
        // A document over the limit (it grew since it was stored) still
        // encodes, alone.
        drop(third);
        let over = budget
            .reserve_to_encode("d", 100 * 1024)
            .await
            .ok()
            .unwrap();
        assert_eq!(budget.left(), 92 * 1024);
        drop(over);
    }

    #[test]
    fn persisted_index_records_its_url() {
        let index = serde_json::json!({
            "package_base_address": "https://up/flat/",
            "registrations_base_url": null,
            "search_query_service": null,
        });
        let JsonValue::Object(map) = index.clone() else {
            unreachable!()
        };
        let stored = serde_json::to_value(PersistedIndex {
            remote_url: "https://up/index.json".into(),
            named_origins: Some(BTreeSet::from(
                [Origin::of("https://cdn.example/").unwrap()],
            )),
            index: map,
        })
        .unwrap();
        // The index keeps its shape; the URL and the origins are two more
        // fields beside it.
        assert_eq!(stored["package_base_address"], "https://up/flat/");
        assert_eq!(
            stored["named_origins"],
            serde_json::json!(["https://cdn.example:443"])
        );
        let parsed: PersistedIndex = serde_json::from_value(stored).unwrap();
        assert_eq!(parsed.remote_url, "https://up/index.json");
        assert_eq!(
            parsed.named_origins,
            Some(BTreeSet::from(
                [Origin::of("https://cdn.example/").unwrap()]
            ))
        );
        assert_eq!(
            serde_json::from_str::<JsonValue>(&parsed.index()).unwrap(),
            index
        );
        // A row written before the URL was recorded belongs to no URL.
        assert!(serde_json::from_value::<PersistedIndex>(index.clone()).is_err());
        // One written before the origins were recorded has none: it is
        // resolved again, and its index reaches no origin but the
        // remote_url's meanwhile.
        let mut old = index.clone();
        old["remote_url"] = "https://up/index.json".into();
        let parsed: PersistedIndex = serde_json::from_value(old).unwrap();
        assert_eq!(parsed.named_origins, None);
        assert_eq!(
            serde_json::from_str::<JsonValue>(&parsed.index()).unwrap(),
            index
        );
    }
}
