//! Proxy repositories of the file store: files fetched from the upstream on
//! first request, cached content-addressed, and re-validated against the
//! upstream once they are older than the repository's `max_age_seconds`.
//!
//! * The format names the upstream URL of a path (its upstream side's
//!   `file` operation; raw's is `<remote_url>/<path>`, each segment
//!   percent-encoded), on an origin the upstream points at. Redirects are
//!   followed (GitHub release assets redirect to
//!   `objects.githubusercontent.com`), every hop through the upstream
//!   client's cloud-metadata guard; the upstream credentials go to the
//!   origin of `remote_url` only.
//! * Re-validation is a conditional GET (`If-None-Match` with the upstream's
//!   `ETag`, `If-Modified-Since` with its `Last-Modified`): a `304` keeps
//!   the copy, new content replaces it. A `max_age_seconds` of `0` never
//!   re-validates. While the upstream is down (or answers an error), the
//!   cached copy is served; a file the upstream no longer has is served
//!   from the cache too, until it is deleted or retention evicts it.
//! * A miss is remembered for `not_found_ttl_seconds` (per instance, keyed
//!   by the repository's `updated_at`, which *Invalidate cache* bumps).
//! * Concurrent first fetches of one file share one upstream request per
//!   instance.
//! * A file the format publishes together with others that list it (apt's
//!   indexes, which a distribution's `InRelease` lists with their sizes and
//!   digests: `FormatSpec::file_releases`) is served consistent with the
//!   first of those the proxy holds, the one clients read: it is due too
//!   once one of them was replaced after it was last checked, and when the
//!   one served lists it as another file and was checked after it. When
//!   the file was stored after that one was last checked, that one is
//!   re-validated first. Each re-validation that leaves the two apart
//!   (the upstream itself is) is not repeated until one of them changes or
//!   is checked again.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, PoisonError, Weak};
use std::time::Duration;

use axum::http::StatusCode;
use forge_core::net::upstream::{RequestClass, UpstreamAuth};
use forge_core::repo::proxy::{
    upstream_credentials, Credentials, DEFAULT_METADATA_TTL_SECONDS, DEFAULT_NOT_FOUND_TTL_SECONDS,
};
use forge_db::model::Repository;
use forge_db::oci_dao;
use forge_db::raw_dao::{self, NewRawFile, RawFile, Redeploy};
use forge_format_api::FormatSpec;
use forge_format_api::{FileLocation, ListedFile};
use forge_storage::BlobRef;
use forge_telemetry::proxy::{Kind as LookupKind, Lookup, Outcome};
use futures_util::TryStreamExt;
use reqwest::header::{CONTENT_TYPE, ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED};
use tracing::Instrument;

use super::store::{content_type, ingest};
use super::{FileError, Files};

/// The gate of one file's upstream requests, by `(repository id, path)`.
type Gates = HashMap<(i64, String), Weak<tokio::sync::Mutex<()>>>;

/// In-flight upstream requests, so concurrent requests for one file share
/// a single upstream fetch per process.
static GATES: LazyLock<Mutex<Gates>> = LazyLock::new(Default::default);

fn gate(repository_id: i64, path: &str) -> Arc<tokio::sync::Mutex<()>> {
    let mut gates = GATES.lock().unwrap_or_else(PoisonError::into_inner);
    if gates.len() >= 1024 {
        gates.retain(|_, weak| weak.strong_count() > 0);
    }
    let key = (repository_id, path.to_string());
    if let Some(existing) = gates.get(&key).and_then(Weak::upgrade) {
        return existing;
    }
    let gate = Arc::new(tokio::sync::Mutex::new(()));
    gates.insert(key, Arc::downgrade(&gate));
    gate
}

fn header_text(
    headers: &reqwest::header::HeaderMap,
    name: reqwest::header::HeaderName,
) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty() && v.len() <= 1024)
        .map(str::to_string)
}

impl Files<'_> {
    /// Keyed by the repository's `updated_at` too, so an administrator's
    /// cache invalidation (which bumps it) forgets the misses on every
    /// instance.
    fn not_found_key(repo: &Repository, path: &str) -> String {
        format!("{}:{}:{path}", repo.id, repo.updated_at.timestamp_micros())
    }

    async fn negative_cached(&self, repo: &Repository, path: &str) -> bool {
        let key = Self::not_found_key(repo, path);
        let hit: Result<bool, ()> = self
            .state
            .cache
            .get_or_try_insert_local(
                "files:upstream-nf",
                &key,
                Duration::from_secs(1),
                || async { Err(()) },
            )
            .await;
        hit.unwrap_or(false)
    }

    async fn remember_not_found(&self, repo: &Repository, path: &str) {
        let ttl = repo
            .not_found_ttl_seconds
            .map(i64::from)
            .unwrap_or(DEFAULT_NOT_FOUND_TTL_SECONDS)
            .max(0) as u64;
        if ttl == 0 {
            return;
        }
        let key = Self::not_found_key(repo, path);
        let _: Result<bool, ()> = self
            .state
            .cache
            .get_or_try_insert_local(
                "files:upstream-nf",
                &key,
                Duration::from_secs(ttl),
                || async { Ok(true) },
            )
            .await;
    }

    async fn credentials(&self, repo: &Repository) -> Result<Option<Credentials>, FileError> {
        upstream_credentials(&self.state.pool, &self.state.envelope, repo)
            .await
            .map_err(|e| FileError::Internal(format!("proxy credentials: {e}")))
    }

    /// Where the upstream keeps `path`, as the format names it;
    /// `None` when the upstream cannot have it.
    async fn upstream_location(
        &self,
        repo: &Repository,
        path: &str,
    ) -> Result<Option<FileLocation>, FileError> {
        let format = self
            .state
            .formats
            .for_repository(repo)
            .map_err(|e| FileError::Unavailable(e.to_string()))?;
        self.state
            .proxy_repo(format)
            .file_url(repo, path)
            .await
            .map_err(|e| {
                tracing::warn!(repo = %repo.name, %path, error = %e, "file proxy: the upstream URL could not be resolved");
                FileError::BadGateway(format!("the upstream could not be reached: {e}"))
            })
    }

    /// GET `url` (the upstream's `path`), conditionally on `cached`'s
    /// validators.
    async fn upstream_get(
        &self,
        repo: &Repository,
        path: &str,
        url: &str,
        cached: Option<&RawFile>,
    ) -> Result<reqwest::Response, FileError> {
        let credentials = self.credentials(repo).await?;
        let auth: Option<UpstreamAuth<'_>> = credentials.as_ref().map(Credentials::auth);
        let mut headers = reqwest::header::HeaderMap::new();
        if let Some(cached) = cached {
            let mut put = |name, value: &Option<String>| {
                if let Some(value) = value
                    .as_deref()
                    .and_then(|v| reqwest::header::HeaderValue::from_str(v).ok())
                {
                    headers.insert(name, value);
                }
            };
            put(IF_NONE_MATCH, &cached.upstream_etag);
            put(IF_MODIFIED_SINCE, &cached.upstream_last_modified);
        }
        self.state
            .upstream
            .for_repository(&repo.name, repo.remote_url.as_deref())
            .send(
                reqwest::Method::GET,
                url,
                RequestClass::Download,
                headers,
                auth.as_ref(),
            )
            .await
            .map_err(|e| {
                tracing::warn!(repo = %repo.name, %path, error = %e, "file proxy: upstream request failed");
                FileError::BadGateway(format!("the upstream could not be reached: {e}"))
            })
    }

    /// Cache a successful upstream response as `path`, unless it is not the
    /// size and digest `location` gives it.
    async fn store_response(
        &self,
        repo: &Repository,
        path: &str,
        location: &FileLocation,
        response: reqwest::Response,
    ) -> Result<RawFile, FileError> {
        let limit = self.state.upstream.config().max_package_bytes;
        if response.content_length().is_some_and(|len| len > limit) {
            return Err(FileError::BadGateway(format!(
                "the upstream file is larger than proxy.max_package_bytes ({limit} bytes)"
            )));
        }
        let headers = response.headers().clone();
        let etag = header_text(&headers, ETAG);
        let last_modified = header_text(&headers, LAST_MODIFIED);
        let declared = header_text(&headers, CONTENT_TYPE);
        let body = response
            .bytes_stream()
            .map_err(|e| std::io::Error::other(e.without_url()));
        let ingested = ingest(self, body, limit).await.map_err(|e| match e {
            FileError::TooLarge(limit) => FileError::BadGateway(format!(
                "the upstream file is larger than proxy.max_package_bytes ({limit} bytes)"
            )),
            FileError::BadRequest(msg) => {
                FileError::BadGateway(format!("the upstream download failed: {msg}"))
            }
            other => other,
        })?;
        let stored = &ingested.stored;
        forge_telemetry::proxy::upstream_bytes(&repo.name, stored.size);
        let digests = Digests {
            size: stored.size,
            sha256: &stored.sha256,
            sha512_base64: &stored.sha512_base64,
            sha1: &ingested.sha1,
            md5: &ingested.md5,
        };
        if !digests.match_location(location) {
            tracing::warn!(
                repo = %repo.name,
                %path,
                size = stored.size,
                sha256 = %stored.sha256,
                expected_size = ?location.size,
                expected_sha256 = ?location.sha256,
                expected_sha512 = ?location.sha512,
                expected_sha1 = ?location.sha1,
                expected_md5 = ?location.md5,
                "file proxy: the upstream's file is not the one its index names; not cached"
            );
            return Err(FileError::BadGateway(
                "the upstream's file does not match the size and digest its index gives it".into(),
            ));
        }
        let content_type = content_type(declared.as_deref(), path);
        let mut tx = forge_db::begin(&self.state.pool).await?;
        if !oci_dao::lock_proxy_upstream(&mut tx, repo.id, repo.remote_url.as_deref()).await? {
            return Err(FileError::Unavailable(
                "the proxy was pointed at another upstream while this was fetched; retry".into(),
            ));
        }
        raw_dao::store(
            &mut tx,
            repo.id,
            &NewRawFile {
                path,
                sha256: &stored.sha256,
                size: i64::try_from(stored.size).map_err(|_| FileError::TooLarge(stored.size))?,
                content_type: &content_type,
                sha512_base64: &stored.sha512_base64,
                sha1: &ingested.sha1,
                md5: &ingested.md5,
                upstream_etag: etag.as_deref(),
                upstream_last_modified: last_modified.as_deref(),
                checked: true,
                immutable: location.immutable,
            },
            stored.ingest_token,
            Redeploy::Allow,
            self.state.config.outbox.grace(),
        )
        .await?;
        tx.commit().await?;
        raw_dao::find(&self.state.pool, repo.id, path)
            .await?
            .ok_or(FileError::NotFound)
    }

    /// The cached `file` of proxy `repo`, re-validated first when it is due.
    pub async fn fresh(&self, repo: &Repository, file: RawFile) -> RawFile {
        let mut lookup = Lookup::start(&repo.name, LookupKind::File);
        let span = lookup.span();
        let file = self
            .fresh_file(repo, file, &mut lookup)
            .instrument(span)
            .await;
        let outcome = lookup.marked().unwrap_or(Outcome::Hit);
        lookup.finish(outcome);
        file
    }

    /// [`Self::fresh`], marking what it does on `lookup`.
    async fn fresh_file(&self, repo: &Repository, file: RawFile, lookup: &mut Lookup) -> RawFile {
        let max_age = self.max_age(repo);
        if file.immutable || max_age == 0 || !repo.online {
            return file;
        }
        let releases = Box::pin(self.releases_in_step(repo, &file)).await;
        if !is_due(&file, max_age) && !releases.file_due(&file) {
            return file;
        }
        let gate = gate(repo.id, &file.path);
        let held = gate.lock().await;
        // Another request may have re-validated it meanwhile.
        let file = match raw_dao::find(&self.state.pool, repo.id, &file.path).await {
            Ok(Some(current)) => {
                if !is_due(&current, max_age)
                    && !Box::pin(self.releases(repo, &current))
                        .await
                        .file_due(&current)
                {
                    return current;
                }
                current
            }
            _ => file,
        };
        let current = match self.revalidate(repo, &file, lookup).await {
            Ok(current) => current,
            Err(error) => {
                lookup.mark(Outcome::StaleServed);
                tracing::warn!(repo = %repo.name, path = %file.path, error = %error.message(), "file proxy: re-validation failed; serving the cached copy");
                return file;
            }
        };
        drop(held);
        if current.blob_sha256 != file.blob_sha256 {
            // New content may be newer than the release served with it.
            Box::pin(self.releases_in_step(repo, &current)).await;
        }
        current
    }

    /// The release files of the cached `file` ([`Releases`]), the one served
    /// re-validated first when `file` was stored after it was last checked
    /// and it lists `file` as another file.
    async fn releases_in_step(&self, repo: &Repository, file: &RawFile) -> Releases {
        let releases = Box::pin(self.releases(repo, file)).await;
        let Some(release) = releases.release_due(file) else {
            return releases;
        };
        // In a task of its own, from a fresh stack: the request is deep
        // already, and a re-validation as deep again.
        let (state, principal, repo_owned, release, since) = (
            self.state.clone(),
            self.principal.clone(),
            repo.clone(),
            release.clone(),
            file.updated_at,
        );
        let refreshed = tokio::spawn(
            async move {
                let files = Files {
                    state: &state,
                    principal,
                };
                let mut lookup = Lookup::start(&repo_owned.name, LookupKind::File);
                let span = lookup.span();
                files
                    .refresh_release(&repo_owned, release, since, &mut lookup)
                    .instrument(span)
                    .await;
                let outcome = lookup.marked().unwrap_or(Outcome::Hit);
                lookup.finish(outcome);
            }
            .instrument(tracing::Span::current()),
        )
        .await;
        if let Err(error) = refreshed {
            tracing::warn!(repo = %repo.name, %error, "file proxy: re-validation of a release failed");
        }
        Box::pin(self.releases(repo, file)).await
    }

    /// Re-validate the cached `release`, unless it was checked at or after
    /// `since` meanwhile.
    async fn refresh_release(
        &self,
        repo: &Repository,
        release: RawFile,
        since: chrono::DateTime<chrono::Utc>,
        lookup: &mut Lookup,
    ) {
        let gate = gate(repo.id, &release.path);
        let _held = gate.lock().await;
        let release = match raw_dao::find(&self.state.pool, repo.id, &release.path).await {
            Ok(Some(current)) => current,
            Ok(None) => return,
            Err(_) => release,
        };
        if release.checked_at.is_some_and(|checked| checked >= since) {
            return;
        }
        if let Err(error) = self.revalidate(repo, &release, lookup).await {
            lookup.mark(Outcome::StaleServed);
            tracing::warn!(repo = %repo.name, path = %release.path, error = %error.message(), "file proxy: re-validation of a release failed; serving the cached copy");
        }
    }

    /// The release files of `file` the proxy holds, and what the first of
    /// them lists for it ([`FormatSpec::file_releases`]).
    async fn releases(&self, repo: &Repository, file: &RawFile) -> Releases {
        let none = Releases {
            held: Vec::new(),
            listed: None,
        };
        let Some(spec) = self.state.formats.spec(&repo.format) else {
            return none;
        };
        let paths = spec.file_releases(&file.path);
        if paths.is_empty() {
            return none;
        }
        let mut held = Vec::new();
        for path in paths {
            match raw_dao::find(&self.state.pool, repo.id, &path).await {
                Ok(Some(release)) => held.push(release),
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(repo = %repo.name, %path, %error, "file proxy: a release file could not be looked up");
                }
            }
        }
        let listed = match held.first() {
            Some(release) => Box::pin(self.listed(repo, &spec, release, &file.path)).await,
            None => None,
        };
        Releases { held, listed }
    }

    /// What `release` lists for the file at `path`, read once per content.
    async fn listed(
        &self,
        repo: &Repository,
        spec: &Arc<dyn FormatSpec>,
        release: &RawFile,
        path: &str,
    ) -> Option<ListedFile> {
        let size = u64::try_from(release.size).ok()?;
        if size > self.state.upstream.config().max_metadata_bytes {
            return None;
        }
        let key = format!(
            "{}:{}:{}:{path}",
            repo.format, release.blob_sha256, release.path
        );
        let found: Result<Option<(u64, String)>, ()> = self
            .state
            .cache
            .get_or_try_insert_local(
                "files:release-listed",
                &key,
                Duration::from_secs(3600),
                || {
                    let (store, spec) = (self.state.blob_store.clone(), spec.clone());
                    let (blob_sha256, s3_key) = (release.blob_sha256.clone(), release.s3_key.clone());
                    let (release_path, path) = (release.path.clone(), path.to_string());
                    let repo = repo.name.clone();
                    // In a task of its own, from a fresh stack: the object
                    // store's reads are deep, and the request is already.
                    async move {
                        let read = tokio::spawn(
                            async move {
                                let blob = BlobRef {
                                    sha256: &blob_sha256,
                                    s3_key: &s3_key,
                                    size,
                                };
                                let bytes = store.read_all(blob).await.map_err(|error| {
                                    tracing::warn!(%repo, path = %release_path, %error, "file proxy: a release file could not be read");
                                })?;
                                tokio::task::spawn_blocking(move || {
                                    spec
                                        .file_listed(&release_path, &bytes, &path)
                                        .map(|listed| (listed.size, listed.sha256))
                                })
                                .await
                                .map_err(|_| ())
                            }
                            .instrument(tracing::Span::current()),
                        );
                        read.await.map_err(|_| ())?
                    }
                },
            )
            .await;
        let (size, sha256) = found.ok().flatten()?;
        Some(ListedFile { size, sha256 })
    }

    /// How long a proxy's cached copy is served before it is re-validated:
    /// a files format's `max_age_seconds`, a package format's metadata TTL.
    fn max_age(&self, repo: &Repository) -> u64 {
        if self.state.formats.stores_files(&repo.format) {
            repo.max_age_seconds()
        } else {
            repo.metadata_ttl_seconds
                .map(i64::from)
                .unwrap_or(DEFAULT_METADATA_TTL_SECONDS)
                .max(0) as u64
        }
    }

    async fn revalidate(
        &self,
        repo: &Repository,
        file: &RawFile,
        lookup: &mut Lookup,
    ) -> Result<RawFile, FileError> {
        let Some(location) = self.upstream_location(repo, &file.path).await? else {
            // The upstream cannot have it (any more): the cached copy stands.
            raw_dao::mark_checked(&self.state.pool, file.id, None, None).await?;
            return Ok(file.clone());
        };
        // A copy that is not the file the upstream's index names now is
        // fetched again whatever its validators say.
        let conditional = Digests::of(file).is_some_and(|d| d.match_location(&location));
        let response = self
            .upstream_get(repo, &file.path, &location.url, conditional.then_some(file))
            .await?;
        let status = response.status();
        if status == StatusCode::NOT_MODIFIED {
            let headers = response.headers();
            raw_dao::mark_checked(
                &self.state.pool,
                file.id,
                header_text(headers, ETAG).as_deref(),
                header_text(headers, LAST_MODIFIED).as_deref(),
            )
            .await?;
            return Ok(file.clone());
        }
        if status.is_success() {
            lookup.mark(Outcome::Fetched);
            return self
                .store_response(repo, &file.path, &location, response)
                .await;
        }
        if matches!(status, StatusCode::NOT_FOUND | StatusCode::GONE) {
            lookup.mark(Outcome::StaleServed);
            tracing::warn!(repo = %repo.name, path = %file.path, "file proxy: the upstream no longer has a cached file; serving the cached copy");
            raw_dao::mark_checked(&self.state.pool, file.id, None, None).await?;
            return Ok(file.clone());
        }
        Err(FileError::BadGateway(format!(
            "the upstream answered {status}"
        )))
    }

    /// Fetch `path` from the upstream of proxy `repo` and cache it. `None`
    /// when the upstream does not have it (or the proxy is offline).
    pub async fn fetch(&self, repo: &Repository, path: &str) -> Result<Option<RawFile>, FileError> {
        let mut lookup = Lookup::start(&repo.name, LookupKind::File);
        let span = lookup.span();
        let result = self
            .fetch_file(repo, path, &mut lookup)
            .instrument(span)
            .await;
        let marked = lookup.marked();
        let outcome = match &result {
            Ok(Some(_)) => marked.unwrap_or(Outcome::Hit),
            Ok(None) => marked.unwrap_or(Outcome::NotFound),
            Err(FileError::BadGateway(_)) => Outcome::UpstreamError,
            Err(_) => Outcome::Error,
        };
        lookup.finish(outcome);
        result
    }

    /// [`Self::fetch`], marking what it finds on `lookup`.
    async fn fetch_file(
        &self,
        repo: &Repository,
        path: &str,
        lookup: &mut Lookup,
    ) -> Result<Option<RawFile>, FileError> {
        if !repo.online {
            lookup.mark(Outcome::Offline);
            return Ok(None);
        }
        if self.negative_cached(repo, path).await {
            lookup.mark(Outcome::NegativeCached);
            return Ok(None);
        }
        let gate = gate(repo.id, path);
        let held = gate.lock().await;
        if let Some(file) = raw_dao::find(&self.state.pool, repo.id, path).await? {
            return Ok(Some(file));
        }
        if self.negative_cached(repo, path).await {
            lookup.mark(Outcome::NegativeCached);
            return Ok(None);
        }
        let Some(location) = self.upstream_location(repo, path).await? else {
            self.remember_not_found(repo, path).await;
            return Ok(None);
        };
        let response = self.upstream_get(repo, path, &location.url, None).await?;
        let status = response.status();
        if matches!(status, StatusCode::NOT_FOUND | StatusCode::GONE) {
            self.remember_not_found(repo, path).await;
            return Ok(None);
        }
        if !status.is_success() {
            tracing::warn!(repo = %repo.name, %path, %status, "file proxy: upstream error");
            return Err(FileError::BadGateway(format!(
                "the upstream answered {status}"
            )));
        }
        lookup.mark(Outcome::Fetched);
        let file = self.store_response(repo, path, &location, response).await?;
        drop(held);
        // The release served may be older than the file.
        if self.max_age(repo) > 0 {
            Box::pin(self.releases_in_step(repo, &file)).await;
        }
        Ok(Some(file))
    }
}

/// The files a cached file is published together with
/// ([`FormatSpec::file_releases`]), as the proxy holds them.
struct Releases {
    /// The ones cached, the one clients read first first.
    held: Vec<RawFile>,
    /// What the first of them lists for the file, when it lists it.
    listed: Option<ListedFile>,
}

impl Releases {
    /// Whether the one served lists `file` as another file.
    fn apart(&self, file: &RawFile) -> bool {
        self.listed.as_ref().is_some_and(|listed| {
            u64::try_from(file.size).ok() != Some(listed.size)
                || !listed.sha256.eq_ignore_ascii_case(&file.blob_sha256)
        })
    }

    /// Whether `file` is due to be consistent with them: one of them was
    /// replaced after it was last checked, or the one served lists it as
    /// another file and was checked after it.
    fn file_due(&self, file: &RawFile) -> bool {
        let Some(checked) = file.checked_at else {
            return true;
        };
        self.held.iter().any(|release| release.updated_at > checked)
            || (self.apart(file)
                && self
                    .held
                    .first()
                    .and_then(|release| release.checked_at)
                    .is_some_and(|release| release > checked))
    }

    /// The one served, when it is due to be consistent with `file`: it
    /// lists `file` as another file, and was last checked before `file`'s
    /// content was stored.
    fn release_due(&self, file: &RawFile) -> Option<&RawFile> {
        let served = self.held.first()?;
        (self.apart(file)
            && served
                .checked_at
                .is_none_or(|checked| checked < file.updated_at))
        .then_some(served)
    }
}

/// What content is: its size and digests (hex, SHA-512 in base64 as the
/// store keeps it).
struct Digests<'a> {
    size: u64,
    sha256: &'a str,
    sha512_base64: &'a str,
    sha1: &'a str,
    md5: &'a str,
}

impl<'a> Digests<'a> {
    /// A cached file's.
    fn of(file: &'a RawFile) -> Option<Self> {
        Some(Digests {
            size: u64::try_from(file.size).ok()?,
            sha256: &file.blob_sha256,
            sha512_base64: &file.sha512_base64,
            sha1: &file.sha1,
            md5: &file.md5,
        })
    }

    /// Whether the content is the size and has every digest `location`
    /// gives it.
    fn match_location(&self, location: &FileLocation) -> bool {
        let hex = |expected: &Option<String>, actual: &str| {
            expected
                .as_deref()
                .is_none_or(|expected| expected.eq_ignore_ascii_case(actual))
        };
        let sha512 = location.sha512.as_deref().is_none_or(|expected| {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .decode(self.sha512_base64)
                .is_ok_and(|bytes| expected.eq_ignore_ascii_case(&hex::encode(bytes)))
        });
        location.size.is_none_or(|size| size == self.size)
            && hex(&location.sha256, self.sha256)
            && hex(&location.sha1, self.sha1)
            && hex(&location.md5, self.md5)
            && sha512
    }
}

/// Whether a cached file is due for re-validation after `max_age` seconds.
fn is_due(file: &RawFile, max_age: u64) -> bool {
    let max_age = chrono::Duration::seconds(i64::try_from(max_age).unwrap_or(i64::MAX / 1000));
    file.checked_at
        .is_none_or(|checked| chrono::Utc::now() - checked >= max_age)
}
