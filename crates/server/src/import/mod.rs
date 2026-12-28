//! Importing a repository from another server into a Forge hosted
//! repository of the same format (NuGet, npm, Docker, raw), one repository
//! at a time. The source is read through the format's own protocol, so it
//! may be any server that speaks it: Nexus, Artifactory, ProGet, BaGet,
//! Verdaccio, Harbor, a `distribution` registry or another Forge.
//!
//! * **NuGet:** a feed's service index (`…/index.json`, [`feed::Feed`]):
//!   its search names the package ids, its package base address lists each
//!   package's versions (unlisted ones included) and serves the `.nupkg`,
//!   its registration says when each version was published and, where the
//!   feed lists it inline, its SHA-512.
//! * **npm:** a registry ([`npm::NpmRegistry`]): its search
//!   (`/-/v1/search`), or where that lists nothing its legacy `/-/all`,
//!   names the packages; each package's full packument lists its versions
//!   with their SHA-512 (`dist.integrity`), publish times (`time`) and
//!   deprecations, and its dist-tags. A tarball is downloaded from the
//!   import's URL, whatever host `dist.tarball` names.
//! * **Docker:** a registry's API ([`ImportSource`]): its catalog
//!   (`/v2/_catalog`) names the images, their tag lists the tags, and the
//!   referrers API the signatures and SBOMs of each copied manifest.
//! * **Raw:** a raw repository ([`raw::RawSource`]), which has no protocol
//!   beyond a `GET` of a path: Nexus' asset listing, or another Forge's JSON
//!   listing, names its files with their checksums and times.
//! * **apt:** an apt repository and one of its distributions
//!   ([`apt::AptSource`]): its `Release` (`InRelease`, checked against the
//!   source's public keys where the import was given them) names a
//!   `Packages` index per component and architecture, each checked against
//!   the SHA-256 `Release` lists, which lists every `.deb` with its
//!   `Filename`, `Size` and SHA-256.
//!
//! An import can name its package ids, images or paths instead (`names`): a
//! feed's search may miss some (Nexus stops at 10,000 packages; a package
//! whose versions are all unlisted is in no search result), Docker Hub, GHCR
//! and ECR serve no catalog, an npm registry may serve neither a search
//! that lists every package nor `/-/all` (an npm import names scopes too,
//! `@acme`), and a plain web server lists no files (a named file is checked
//! against its `.sha256` sidecar, where it has one).
//!
//! An administrator starts an import on a hosted repository
//! ([`crate::admin::imports`]); this worker runs it, on one instance at a
//! time: it claims a queued import (or one whose instance died) with a
//! lease in Postgres and renews the lease while it works, like the
//! retention worker.
//!
//! 1. **Scan.** The source's listing (the search, the catalog or the names)
//!    is walked page by page; each page's versions or tags become pending
//!    items and the page's cursor the import's, in one transaction, so a
//!    scan resumes after a restart, a failure or a cancel at the page it
//!    had not recorded.
//! 2. **Copy.** Pending items are copied, `concurrency` at a time:
//!    * a package (NuGet) is streamed from the feed into staging, verified
//!      against the SHA-512 the feed lists (where it lists one), and written
//!      through the hosted write path ([`HostedWrite::import_staged`]):
//!      format validation, the package selectors of the administrator who
//!      started the import, the repository's upload limit, CAS dedup and
//!      the audit trail (`action = "import"`). A version Forge holds with
//!      the SHA-512 the feed lists is skipped without a download; without
//!      one, the download is compared;
//!    * a Docker tag is copied through the registry
//!      ([`crate::images::Registry::import_tag`]): digests are kept,
//!      multi-platform indexes arrive with every child manifest. The
//!      referrers the source's referrers API lists for the tag's manifest
//!      become items of their own, copied once their subject is in Forge
//!      ([`crate::images::Registry::import_referrer`]); a source without
//!      the API serves them under tags (the referrers tag schema's
//!      `sha256-<digest>`, cosign's `sha256-<digest>.sig`), copied like any
//!      other;
//!    * what the source says is kept: a NuGet version's publish time becomes
//!      its creation time (nuget.org's `1900-01-01` for an unlisted version
//!      is no publish time), and a version its registration lists as
//!      unlisted is unlisted in Forge (one the source unlists or relists
//!      later follows it on the next run, unless a listing changed in Forge
//!      makes it a conflict). The protocols carry no last download, so an
//!      imported version counts as downloaded at its import, and no push
//!      time for a tag, so a tag is created at its import;
//!    * a `.deb` (apt) is downloaded from the import's URL and its
//!      `Filename`, verified against the size and SHA-256 its index lists,
//!      and written through the hosted write path under the component the
//!      source lists it in. One Forge holds with that SHA-256 is skipped
//!      without a download, and one it holds with another is a conflict
//!      decided without one. apt's indexes carry no publish time: a package
//!      is created at its import;
//!    * a raw file is downloaded from the import's URL and its path,
//!      verified against its size and the checksums the source lists, and
//!      stored through the file store ([`crate::files::store::import`]):
//!      the path rules, the administrator's selectors, the read-only policy,
//!      CAS dedup and the audit trail. Its upload time and last download are
//!      the source's (Nexus' `blobCreated` and `lastDownloaded`, another
//!      Forge's `last_modified` and `last_downloaded`, a web server's
//!      `Last-Modified`), its last download the import's where the source
//!      names none. A path Forge refuses fails as its item;
//!    * a version Forge holds with other bytes is a conflict: skipped and
//!      reported (`skip`), replaced (`overwrite`), or it fails the import
//!      (`fail`);
//!    * npm: a version's deprecation comes along, and once the versions are
//!      copied, the dist-tags are set (`tag` items). A dist-tag Forge points
//!      at another version, or a deprecation Forge gives otherwise, is a
//!      conflict too, unless an earlier import of the repository set what
//!      Forge holds: then it follows the source (a tag the source moved
//!      since moves along).
//!
//! A dry run scans and decides every item (`planned`, `identical`,
//! `conflict`) without writing a package; it downloads no package. Running
//! an import again later copies only what is new at the source, so a
//! cutover is an import, then a final one just before clients switch to
//! Forge.
//!
//! An import stored before imports read the format's protocol names a
//! Nexus server and repository; it reads the same repository through its
//! protocol ([`source_url`]).
//!
//! A failed item can be retried on its own, and a cancelled or failed
//! import resumed ([`forge_db::import_dao::requeue`]). The source's
//! password is sealed with the secret encryption and deleted when the
//! import completes.

pub mod apt;
pub mod feed;
pub mod npm;
pub mod raw;

use std::collections::HashMap;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use chrono::{DateTime, Datelike, Utc};
use forge_core::auth::principal::{AuthMethod, Principal};
use forge_core::authz::{Level, PackageFilter};
use forge_core::net::redact::UrlRedactor;
use forge_core::repo::hosted::HostedWrite;
use forge_core::repo::proxy::Credentials;
use forge_core::repo::{DeleteOutcome, ImportOptions, ImportOutcome, RepoKind, WriteError};
use forge_crypto::PlaintextSecret;
use forge_db::import_dao::{self, ImportItem, NewItem, RepositoryImport};
use forge_db::model::{DeploymentPolicy, Repository};
use forge_db::{component_dao, raw_dao, repository_dao, secret_dao, tag_dao, user_dao};
use forge_format_api::files;
use forge_format_api::images::ImageError;
use forge_format_api::VersionMetadata;
use forge_storage::StagedBlob;
use futures_util::future::BoxFuture;
use futures_util::{FutureExt, StreamExt, TryStreamExt};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::files::store::{self as file_store, Imported, ImportedFile};
use crate::files::Files;
use crate::images::import::{ImageImportOptions, ImageOutcome, ImportSource};
use crate::images::{Failure, Registry};
use crate::state::AppState;
use apt::{AptSource, Keyring};
use feed::Feed;
use npm::NpmRegistry;
use raw::RawSource;

/// The formats an import copies: NuGet, npm and apt packages, Docker images
/// into the image store, and raw files into the file store.
pub const FORMATS: &[&str] = &["nuget", "npm", "docker", "raw", "apt"];

/// Why an import into a read-only repository is refused, or fails.
pub const READ_ONLY: &str =
    "the repository's deployment policy is read_only: an import writes nothing into it";

/// How often an idle instance looks for an import to run.
const POLL_INTERVAL: Duration = Duration::from_secs(5);

/// The lease a running import is held with; renewed every third of it.
const LEASE_SECONDS: i64 = 120;

/// How long a shutdown waits for the running import to be released.
const STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// Pending items read at a time.
const BATCH: i64 = 64;

/// Items failing in a row that stop an import (the source went away, the
/// credentials stopped working): it fails, and can be resumed.
const MAX_CONSECUTIVE_FAILURES: usize = 25;

/// Attempts at a read of the source's listing before the import fails.
const PAGE_ATTEMPTS: u32 = 4;

/// How often a copy looks whether it was cancelled (or lost its lease).
const CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// Package ids a page of a feed's search names.
pub const SEARCH_PAGE: u32 = 100;

/// npm packages a scan page reads: a page of the registry's search, or of
/// its `/-/all`.
pub const NPM_PAGE: u32 = 100;

/// Images a page of a registry's catalog names.
const CATALOG_PAGE: u32 = 100;

/// Tags read at a time.
const TAGS_PAGE: u32 = 1000;

/// Named package ids or images a scan page reads.
const NAMES_PAGE: usize = 20;

/// Entries of an apt `Packages` index a scan page records.
const APT_PAGE: usize = 500;

/// Where an apt scan is, as the import stores it: `<component>/<architecture>
/// <entries recorded>`, and `@<SHA-256>` of the index they were read from,
/// as `Release` lists its first file. An index another run reads may be
/// another one, whose entries have moved.
///
/// An instance of a release that knows no digest takes the entries recorded
/// for unreadable, and reads the index from its start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AptCursor<'a> {
    /// The index's ([`forge_format_apt::import::Index::key`]).
    key: &'a str,
    recorded: usize,
    /// `None` at the start of an index, and in a cursor of a release that
    /// stored none.
    sha256: Option<&'a str>,
}

impl<'a> AptCursor<'a> {
    fn parse(cursor: &'a str) -> Option<Self> {
        let (key, at) = cursor.rsplit_once(' ')?;
        let (recorded, sha256) = match at.split_once('@') {
            Some((recorded, sha256)) => (recorded, Some(sha256)),
            None => (at, None),
        };
        Some(AptCursor {
            key,
            recorded: recorded.parse().unwrap_or(0),
            sha256,
        })
    }

    /// How many entries of the index `key` are recorded already, when
    /// `Release` lists it as `sha256` now: none unless it is the index they
    /// were read from. It is then read from its start again; an item
    /// recorded already is not recorded twice.
    fn offset_in(&self, key: &str, sha256: Option<&str>) -> usize {
        if self.key == key && self.sha256.is_some() && self.sha256 == sha256 {
            self.recorded
        } else {
            0
        }
    }
}

impl std::fmt::Display for AptCursor<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.key, self.recorded)?;
        match self.sha256 {
            Some(sha256) => write!(f, "@{sha256}"),
            None => Ok(()),
        }
    }
}

/// The most package ids or images an import names.
pub const MAX_NAMES: usize = 10_000;

/// What went wrong reading the source.
#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    /// The source could not be reached, or the transfer failed.
    #[error("the source is unreachable: {0}")]
    Unreachable(String),
    /// The source cannot answer now (a registry's error, its rate limit).
    #[error("{0}")]
    Unavailable(String),
    /// The credentials were refused (or may not see the resource).
    #[error("{0}")]
    Refused(String),
    /// Any other answer than the one asked for.
    #[error("the source answered {status} for {url}")]
    Status { status: StatusCode, url: String },
    /// The answer was not what the protocol describes.
    #[error("{0}")]
    Invalid(String),
}

impl SourceError {
    /// Whether trying again later may succeed.
    pub fn is_transient(&self) -> bool {
        match self {
            SourceError::Unreachable(_) | SourceError::Unavailable(_) => true,
            SourceError::Status { status, .. } => {
                status.is_server_error() || *status == StatusCode::TOO_MANY_REQUESTS
            }
            SourceError::Refused(_) | SourceError::Invalid(_) => false,
        }
    }

    /// A failure of the registry reading the source.
    pub fn of_image(e: Failure) -> Self {
        let text = e.message();
        match e.error {
            ImageError::Unavailable(_) | ImageError::RateLimited => SourceError::Unavailable(text),
            ImageError::InvalidCredentials | ImageError::Denied { .. } => {
                SourceError::Refused(text)
            }
            _ => SourceError::Invalid(text),
        }
    }
}

/// What an import's scan walks (its `scan_listing`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listing {
    /// A NuGet feed's search.
    Search,
    /// A registry's catalog.
    Catalog,
    /// An npm registry's legacy listing of every package, `/-/all`.
    All,
    /// Raw: Nexus' asset listing (`/service/rest/v1/assets`).
    Assets,
    /// Raw: another Forge's JSON listing, a directory at a time.
    Directories,
    /// apt: the `Packages` indexes the distribution's `Release` names.
    Release,
    /// The package ids, images or paths the import names.
    Names,
}

impl Listing {
    /// The listing of a new import.
    pub fn of(images: bool, named: bool) -> Listing {
        match (images, named) {
            (_, true) => Listing::Names,
            (true, false) => Listing::Catalog,
            (false, false) => Listing::Search,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Listing::Search => "search",
            Listing::Catalog => "catalog",
            Listing::All => "all",
            Listing::Assets => "assets",
            Listing::Directories => "directories",
            Listing::Release => "release",
            Listing::Names => "names",
        }
    }

    fn parse(s: &str) -> Listing {
        match s {
            "catalog" => Listing::Catalog,
            "all" => Listing::All,
            "assets" => Listing::Assets,
            "directories" => Listing::Directories,
            "release" => Listing::Release,
            "names" => Listing::Names,
            _ => Listing::Search,
        }
    }
}

/// The protocol an import reads its source through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// A NuGet v3 feed.
    NuGet,
    /// An npm registry.
    Npm,
    /// A registry API (Docker / OCI images).
    Images,
    /// A raw repository: its files at their paths, and a listing of them.
    Raw,
    /// An apt repository: a distribution's `Release` and `Packages`
    /// indexes, and the pool.
    Apt,
}

impl Protocol {
    /// The protocol of a repository of `format` (`images`: an images
    /// format).
    pub fn of(format: &str, images: bool) -> Protocol {
        match format {
            _ if images => Protocol::Images,
            "npm" => Protocol::Npm,
            "raw" => Protocol::Raw,
            "apt" => Protocol::Apt,
            _ => Protocol::NuGet,
        }
    }
}

/// Where in a Nexus server a repository is: `<url>/repository/<name>`.
/// Nexus serves a NuGet repository's service index below it, an npm
/// repository's registry, an apt repository and a raw repository's files at
/// it, and a Docker
/// repository's registry API at it (for reads, on its own port), unless the
/// repository has a connector of its own (`registry_url`).
pub fn nexus_source_url(
    url: &str,
    repository: &str,
    registry_url: Option<&str>,
    protocol: Protocol,
) -> String {
    let path = format!("{}/repository/{repository}", url.trim_end_matches('/'));
    match (protocol, registry_url) {
        (Protocol::Images, Some(registry_url)) => registry_url.to_string(),
        (Protocol::Images | Protocol::Npm | Protocol::Raw | Protocol::Apt, _) => path,
        (Protocol::NuGet, _) => format!("{path}/index.json"),
    }
}

/// The source `import` reads: its `url`, or, for an import stored before
/// imports read the format's protocol (a Nexus server and repository), that
/// repository's service index or registry API ([`nexus_source_url`]).
pub fn source_url(import: &RepositoryImport, protocol: Protocol) -> String {
    match &import.source_repository {
        Some(repository) => nexus_source_url(
            &import.url,
            repository,
            import.registry_url.as_deref(),
            protocol,
        ),
        None => import.url.clone(),
    }
}

/// Stops an [`ImportWorker`] in order: its run ends where it is and releases
/// the import, which another instance continues at once. A worker that is
/// only aborted leaves its lease to expire, and that counts as a run that
/// killed its instance ([`import_dao::claim_next`]).
#[derive(Clone, Default)]
pub struct ImportStop {
    stopped: CancellationToken,
    /// Held while the worker claims, runs and releases an import.
    busy: Arc<tokio::sync::Mutex<()>>,
}

impl ImportStop {
    /// Have the worker claim nothing more, and wait until it released the
    /// import it runs (at most [`STOP_TIMEOUT`]).
    pub async fn stop(&self) {
        self.stopped.cancel();
        if tokio::time::timeout(STOP_TIMEOUT, self.busy.lock())
            .await
            .is_err()
        {
            tracing::warn!("the running import was not released in time; its lease expires");
        }
    }
}

/// The worker running imports on this instance.
pub struct ImportWorker {
    state: AppState,
    stop: ImportStop,
}

impl ImportWorker {
    pub fn new(state: AppState) -> Self {
        ImportWorker {
            state,
            stop: ImportStop::default(),
        }
    }

    /// Have `stop` stop this worker.
    pub fn with_stop(mut self, stop: ImportStop) -> Self {
        self.stop = stop;
        self
    }

    /// Look for an import every few seconds and run each that is due, until
    /// the worker is stopped; the loop then idles until it is aborted.
    pub fn spawn_loop(self) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(POLL_INTERVAL);
            loop {
                ticker.tick().await;
                if self.stop.stopped.is_cancelled() {
                    std::future::pending::<()>().await;
                }
                loop {
                    match self.tick().await {
                        Ok(Some(_)) => {}
                        Ok(None) => break,
                        Err(e) => {
                            tracing::error!(error = %e, "import tick failed");
                            break;
                        }
                    }
                }
            }
        })
    }

    /// Claim one import that is due and run it until it completes, fails,
    /// is cancelled, loses its lease or the worker is stopped. Returns its
    /// id, `None` when no import is due or the worker is stopped.
    pub async fn tick(&self) -> sqlx::Result<Option<i64>> {
        let _busy = self.stop.busy.lock().await;
        if self.stop.stopped.is_cancelled() {
            return Ok(None);
        }
        let pool = &self.state.pool;
        let claimed = {
            let mut tx = forge_db::begin(pool).await?;
            let now = forge_db::db_now(&mut *tx).await?;
            let claimed =
                import_dao::claim_next(&mut tx, now, chrono::Duration::seconds(LEASE_SECONDS))
                    .await?;
            tx.commit().await?;
            claimed
        };
        let Some((import, run_id)) = claimed else {
            return Ok(None);
        };
        let id = import.id;
        let urls = UrlRedactor::of(Some(&import.url));
        tracing::info!(
            import = id,
            repository_id = import.repository_id,
            source = %urls.url(&import.url),
            source_repository = import.source_repository.as_deref(),
            phase = %import.phase,
            "import started"
        );
        let lost = Arc::new(AtomicBool::new(false));
        let heartbeat = AbortOnDrop(spawn_heartbeat(pool.clone(), id, run_id, lost.clone()));
        let run = Run {
            state: &self.state,
            import,
            run_id,
            lost,
            stopping: AtomicBool::new(false),
            last_search: std::sync::Mutex::new(Vec::new()),
            npm_all: tokio::sync::Mutex::new(None),
            apt_release: tokio::sync::Mutex::new(None),
            apt_index: tokio::sync::Mutex::new(None),
        };
        let end = tokio::select! {
            biased;
            end = AssertUnwindSafe(run.execute()).catch_unwind() => end.unwrap_or_else(|panic| {
                End::Failed(format!("the import panicked: {}", panic_text(&*panic)))
            }),
            () = self.stop.stopped.cancelled() => End::Stopped,
        };
        drop(heartbeat);
        let (state, error) = match &end {
            End::Completed => ("completed", None),
            End::Cancelled => ("cancelled", None),
            End::Failed(error) => ("failed", Some(error.as_str())),
            End::LeaseLost => {
                tracing::warn!(
                    import = id,
                    "import lease lost; another instance continues it"
                );
                return Ok(Some(id));
            }
            End::Stopped => {
                if import_dao::release(pool, id, run_id).await? {
                    tracing::info!(import = id, "import released: the instance is stopping");
                }
                return Ok(Some(id));
            }
        };
        if import_dao::finish(pool, id, run_id, state, error).await? {
            tracing::info!(
                import = id,
                state,
                error = error.map(|e| urls.text(e)),
                "import ended"
            );
        } else {
            tracing::warn!(import = id, "import lease lost before it ended");
        }
        Ok(Some(id))
    }
}

/// How a run ended.
enum End {
    Completed,
    Cancelled,
    Failed(String),
    /// Another instance holds the import now; it records the outcome.
    LeaseLost,
    /// The instance is shutting down; another continues the import.
    Stopped,
}

fn db_failed(e: sqlx::Error) -> End {
    tracing::error!(error = %e, "import: database error");
    End::Failed(format!("database error: {e}"))
}

/// Where the items of a run come from and go.
enum Target {
    /// NuGet: from a feed, through the hosted write path.
    Packages {
        feed: Box<Feed>,
        writer: Box<HostedWrite>,
    },
    /// npm: from a registry, through the hosted write path; the dist-tags
    /// and deprecations beside it, as the administrator's package
    /// selectors (`filter`) allow.
    Npm {
        registry: Box<NpmRegistry>,
        writer: Box<HostedWrite>,
        filter: PackageFilter,
    },
    /// Docker: from a registry's API, through the registry.
    Images {
        registry: Registry,
        source: ImportSource,
    },
    /// Raw: from a raw repository, through the file store.
    Files { source: Box<RawSource> },
    /// apt: from an apt repository's pool, through the hosted write path.
    Apt {
        source: Box<AptSource>,
        writer: Box<HostedWrite>,
    },
}

/// What a run works with.
struct Ctx {
    repo: Repository,
    principal: Principal,
    target: Target,
    /// The repository's upload limit.
    limit: u64,
    /// The source's URL, for the audit trail: as the log shows it.
    source: String,
}

/// What the source says of an item beyond its name and version (an item's
/// `source`). An item an import stored before reads as none of it (and as
/// listed).
#[derive(Debug, Serialize, Deserialize)]
struct ItemSource {
    /// NuGet: the registration lists the version (nuget.org's `1900-01-01`
    /// publish time reads as unlisted). True where the registration does
    /// not say, and for every other format.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    listed: bool,
    /// The package's SHA-512, base64, where the feed lists it (raw: where
    /// Nexus lists it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sha512: Option<String>,
    /// npm: `dist.integrity` (an SRI string) and `dist.shasum` (hex SHA-1),
    /// checked where no SHA-512 is listed (an old package's SHA-1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    integrity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shasum: Option<String>,
    /// npm: where the tarball is downloaded, below the import's URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tarball: Option<String>,
    /// npm: why the version is deprecated, if it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deprecated: Option<String>,
    /// npm, a `tag` item: the version the dist-tag points at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    /// Raw: the file's SHA-256 and SHA-1 (hex), where the source lists them.
    /// apt: the package's SHA-256 (hex), its SHA-512 (in `sha512`, base64)
    /// where its index lists one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sha1: Option<String>,
    /// Raw: the SHA-256 is the one its `.sha256` sidecar holds.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    sidecar: bool,
    /// Raw: the content type the source lists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    content_type: Option<String>,
    /// Why the item fails without being copied (raw: a path Forge refuses;
    /// apt: an index entry that names no `.deb` below the repository, a
    /// component Forge does not publish; any format: a name the source
    /// failed on while the scan read it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// apt: where the package is, below the import's URL (its index's
    /// `Filename`), and the component its index is of.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    component: Option<String>,
    /// Raw: a named file the source did not have when it was scanned.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    missing: bool,
}

impl Default for ItemSource {
    fn default() -> Self {
        ItemSource {
            listed: true,
            sha512: None,
            integrity: None,
            shasum: None,
            tarball: None,
            deprecated: None,
            target: None,
            sha256: None,
            sha1: None,
            sidecar: false,
            content_type: None,
            error: None,
            filename: None,
            component: None,
            missing: false,
        }
    }
}

fn yes() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

/// A version, tag or file the scan found.
struct Found {
    /// `component`, `tag` (an npm dist-tag) or `file` (raw).
    kind: &'static str,
    name: String,
    /// Empty for a named package or image the source does not have, and
    /// for a file.
    version: String,
    /// The size the source lists (raw).
    size: Option<i64>,
    published_at: Option<DateTime<Utc>>,
    /// When the source last served it (raw).
    downloaded_at: Option<DateTime<Utc>>,
    /// Who uploaded it to the source (raw, from Nexus).
    uploader: Option<String>,
    source: ItemSource,
}

impl Found {
    /// A package version or image tag.
    fn component(
        name: &str,
        version: String,
        published_at: Option<DateTime<Utc>>,
        source: ItemSource,
    ) -> Found {
        Found {
            kind: "component",
            name: name.to_string(),
            version,
            size: None,
            published_at,
            downloaded_at: None,
            uploader: None,
            source,
        }
    }

    /// A named package or image the source does not have: an item that
    /// fails, so the import reports it.
    fn missing(name: &str) -> Found {
        Found::component(name, String::new(), None, ItemSource::default())
    }

    /// A name the source failed on while the scan read it: an item that
    /// fails with `error`, so the import reports it and goes on.
    fn failed(target: &Target, name: &str, error: String) -> Found {
        let source = ItemSource {
            error: Some(error),
            ..ItemSource::default()
        };
        match target {
            Target::Files { .. } => file_item(name, source),
            _ => Found::component(name, String::new(), None, source),
        }
    }
}

/// One page of the scan: what it found, and the cursor of the next page
/// (`None`: the scan is complete).
struct Page {
    found: Vec<Found>,
    next: Option<String>,
    /// A search: how many packages it has walked with this page.
    walked: Option<i64>,
}

/// What became of one item.
enum Copied {
    /// It ends in `state`.
    Item {
        state: &'static str,
        detail: Option<String>,
        bytes: u64,
    },
    /// A manifest the source holds by digest that is no referrer: forgotten.
    NotReferrer,
}

/// How a recorded item bears on the run.
enum Recorded {
    Done,
    /// The run is ending: the item was left pending.
    NotStarted,
    Failed(String),
    /// A conflict, and the import fails on conflicts.
    Conflict(String),
}

/// One run of one import, on this instance.
struct Run<'a> {
    state: &'a AppState,
    import: RepositoryImport,
    run_id: Uuid,
    /// Set by the heartbeat once the lease is lost.
    lost: Arc<AtomicBool>,
    /// Set once the run is to end: no further item is started.
    stopping: AtomicBool,
    /// The ids of the search page read last: a feed whose search ignores
    /// `skip` answers the same page again.
    last_search: std::sync::Mutex<Vec<String>>,
    /// npm: the names `/-/all` lists, once read (`Some(None)`: the registry
    /// does not serve it).
    npm_all: tokio::sync::Mutex<Option<Option<Arc<Vec<String>>>>>,
    /// apt: the distribution's `Release`, once read.
    apt_release: tokio::sync::Mutex<Option<Arc<forge_format_apt::import::Release>>>,
    /// apt: the entries of the index the scan is in, by its key, once read.
    apt_index: tokio::sync::Mutex<Option<(String, Arc<Vec<forge_format_apt::import::Entry>>)>>,
}

impl Run<'_> {
    async fn execute(&self) -> End {
        let ctx = match self.prepare().await {
            Ok(ctx) => ctx,
            Err(end) => return end,
        };
        if self.import.phase == "scan" {
            if let Err(end) = self.scan(&ctx).await {
                return end;
            }
        }
        match self.copy(&ctx).await {
            Ok(()) => End::Completed,
            Err(end) => end,
        }
    }

    /// The repository, the administrator the import runs as, and the
    /// clients of the source.
    async fn prepare(&self) -> Result<Ctx, End> {
        let pool = &self.state.pool;
        let import = &self.import;
        let repo = repository_dao::find_repository_by_id(pool, import.repository_id)
            .await
            .map_err(db_failed)?
            .ok_or_else(|| End::Failed("the repository was deleted".into()))?;
        if repo.kind() != RepoKind::Hosted || !FORMATS.contains(&repo.format.as_str()) {
            return Err(End::Failed(format!(
                "imports go to a hosted NuGet, npm, Docker, raw or apt repository; {} is a {} {} repository",
                repo.name, repo.format, repo.kind
            )));
        }
        // Frozen after the import was queued: it writes nothing.
        if repo.deployment_policy() == DeploymentPolicy::ReadOnly {
            return Err(End::Failed(READ_ONLY.into()));
        }

        // The import runs with the authority of the administrator who
        // started it, as long as they are one.
        let gone =
            || End::Failed("the administrator who started the import no longer is one".into());
        let user_id = import.created_by.ok_or_else(gone)?;
        let user = user_dao::find_user_by_id(pool, user_id)
            .await
            .map_err(db_failed)?
            .filter(|user| user.active)
            .ok_or_else(gone)?;
        let principal = Principal::User {
            user_id: user.id,
            token_id: None,
            method: AuthMethod::Session,
        };
        if !self.state.authz.is_global_admin(&principal).await {
            return Err(gone());
        }

        let password = secret_dao::get_import_password(pool, &self.state.envelope, import.id)
            .await
            .map_err(|e| End::Failed(format!("the import's password cannot be read: {e}")))?;
        if import.username.is_some() && password.is_none() {
            return Err(End::Failed(
                "the import has no password; resume it with the source's password".into(),
            ));
        }

        let images = self.state.formats.stores_images(&repo.format);
        let protocol = Protocol::of(&repo.format, images);
        let url = source_url(import, protocol);
        let target = if protocol == Protocol::Raw {
            Target::Files {
                source: Box::new(RawSource::new(
                    self.state.upstream.clone(),
                    &url,
                    import.username.clone(),
                    password,
                )),
            }
        } else if images {
            let credentials = match (&import.username, password) {
                (Some(username), Some(password)) => {
                    Some(Credentials::for_url(&url, username.clone(), password))
                }
                _ => None,
            };
            Target::Images {
                registry: self.state.registry(),
                source: ImportSource::new(&url, credentials, format!("import:{}", import.id)),
            }
        } else {
            let format = self
                .state
                .formats
                .for_repository(&repo)
                .map_err(|e| End::Failed(e.to_string()))?;
            // An npm registry and an apt repository need nothing resolved:
            // their documents are at fixed URLs.
            let feed = match protocol {
                Protocol::Npm | Protocol::Apt => None,
                _ => Some(
                    self.retrying("reading the feed's service index", || {
                        let (http, format, url) =
                            (self.state.upstream.clone(), format.clone(), url.clone());
                        let (username, password) = (import.username.clone(), password.clone());
                        async move { Feed::open(http, format, &url, username, password).await }
                            .boxed()
                    })
                    .await?,
                ),
            };
            let authz = &self.state.authz;
            let filter = authz
                .package_filter_for(&principal, &repo, Level::Write)
                .await;
            let replace = authz
                .package_filter_for(&principal, &repo, Level::Delete)
                .await;
            let role_filter = authz
                .role_package_filter_for(&principal, &repo, Level::Write)
                .await;
            let role_replace = authz
                .role_package_filter_for(&principal, &repo, Level::Delete)
                .await;
            let writer = Box::new(crate::dispatch::hosted_write(
                self.state,
                format,
                repo.id,
                repo.name.clone(),
                principal.clone(),
                filter.clone(),
                replace,
                role_filter,
                role_replace,
            ));
            match feed {
                Some(feed) => Target::Packages {
                    feed: Box::new(feed),
                    writer,
                },
                None if protocol == Protocol::Apt => {
                    let distribution = import.distribution.clone().ok_or_else(|| {
                        End::Failed("the import names no distribution of the source".into())
                    })?;
                    let keys =
                        match import.public_key.as_deref() {
                            Some(armored) => Some(Keyring::parse(armored).map_err(|e| {
                                End::Failed(format!("the import's public key: {e}"))
                            })?),
                            None => None,
                        };
                    Target::Apt {
                        source: Box::new(AptSource::new(
                            self.state.upstream.clone(),
                            &url,
                            &distribution,
                            import.username.clone(),
                            password,
                            keys,
                        )),
                        writer,
                    }
                }
                None => Target::Npm {
                    registry: Box::new(NpmRegistry::new(
                        self.state.upstream.clone(),
                        &url,
                        import.username.clone(),
                        password,
                    )),
                    writer,
                    filter,
                },
            }
        };
        Ok(Ctx {
            limit: self.state.upload_limit(&repo),
            source: UrlRedactor::of(Some(&url)).url(&url),
            repo,
            principal,
            target,
        })
    }

    /// `error`, whose text may name the source's URLs, as the log shows it.
    fn shown(&self, error: &dyn std::fmt::Display) -> String {
        UrlRedactor::of(Some(&self.import.url)).text(&error.to_string())
    }

    /// Stop when the lease is lost or an administrator cancelled.
    async fn check(&self) -> Result<(), End> {
        if self.lost.load(Ordering::Relaxed) {
            return Err(End::LeaseLost);
        }
        match import_dao::poll(&self.state.pool, self.import.id, self.run_id).await {
            Ok(None) => Err(End::LeaseLost),
            Ok(Some(true)) => Err(End::Cancelled),
            Ok(Some(false)) => Ok(()),
            Err(e) => Err(db_failed(e)),
        }
    }

    /// A read of the source, retried with a backoff while its failure may
    /// pass.
    async fn retrying<'f, T>(
        &self,
        what: &str,
        read: impl FnMut() -> BoxFuture<'f, Result<T, SourceError>> + Send,
    ) -> Result<T, End> {
        self.retried(what, read)
            .await
            .map_err(|e| End::Failed(format!("{what}: {e}")))
    }

    /// A read of the source, retried with a backoff while its failure may
    /// pass; the last failure once it does not.
    async fn retried<'f, T>(
        &self,
        what: &str,
        mut read: impl FnMut() -> BoxFuture<'f, Result<T, SourceError>> + Send,
    ) -> Result<T, SourceError> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match read().await {
                Ok(read) => return Ok(read),
                Err(e) if e.is_transient() && attempt < PAGE_ATTEMPTS => {
                    tracing::warn!(import = self.import.id, error = %self.shown(&e), attempt, "{what} failed; retrying");
                    tokio::time::sleep(Duration::from_secs(1 << attempt)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Walk the listing from the stored cursor, recording each page's
    /// items with the cursor of the next page.
    async fn scan(&self, ctx: &Ctx) -> Result<(), End> {
        let listing = Listing::parse(&self.import.scan_listing);
        let mut cursor = self.import.cursor.clone();
        loop {
            self.check().await?;
            let what = format!("reading the source's {}", listing.as_str());
            let page = self
                .retrying(&what, || self.page(ctx, listing, cursor.as_deref()).boxed())
                .await?;
            let phase = if page.next.is_some() { "scan" } else { "copy" };
            let sources: Vec<serde_json::Value> = page
                .found
                .iter()
                .map(|found| serde_json::to_value(&found.source).unwrap_or_default())
                .collect();
            let new_items: Vec<NewItem<'_>> = page
                .found
                .iter()
                .zip(&sources)
                .map(|(found, source)| NewItem {
                    kind: found.kind,
                    name: &found.name,
                    version: &found.version,
                    size: found.size,
                    published_at: found.published_at,
                    downloaded_at: found.downloaded_at,
                    uploader: found.uploader.as_deref(),
                    source,
                })
                .collect();
            let pool = &self.state.pool;
            let mut tx = forge_db::begin(pool).await.map_err(db_failed)?;
            import_dao::insert_items(&mut tx, self.import.id, &new_items)
                .await
                .map_err(db_failed)?;
            let held = import_dao::save_scan_page(
                &mut tx,
                self.import.id,
                self.run_id,
                page.next.as_deref(),
                phase,
                page.walked,
            )
            .await
            .map_err(db_failed)?;
            if !held {
                return Err(End::LeaseLost);
            }
            tx.commit().await.map_err(db_failed)?;
            match page.next {
                Some(next) => cursor = Some(next),
                None => return Ok(()),
            }
        }
    }

    /// One page of the listing after `cursor`: its package ids' versions,
    /// or its images' tags.
    async fn page(
        &self,
        ctx: &Ctx,
        listing: Listing,
        cursor: Option<&str>,
    ) -> Result<Page, SourceError> {
        let concurrency = self.import.concurrency.clamp(1, 16) as usize;
        match (&ctx.target, listing) {
            (_, Listing::Names) => {
                let names = self.import.names.as_deref().unwrap_or_default();
                let start = cursor
                    .and_then(|c| c.parse::<usize>().ok())
                    .unwrap_or(0)
                    .min(names.len());
                let end = (start + NAMES_PAGE).min(names.len());
                let found = self
                    .expand(ctx, &names[start..end], true, concurrency)
                    .await?;
                Ok(Page {
                    found,
                    next: (end < names.len()).then(|| end.to_string()),
                    walked: None,
                })
            }
            (Target::Packages { feed, .. }, Listing::Search) => {
                let skip = cursor.and_then(|c| c.parse::<u32>().ok()).unwrap_or(0);
                let Some((_, ids)) = feed.search(skip, SEARCH_PAGE).await? else {
                    return Err(SourceError::Invalid(
                        "the feed offers no search; name the packages to import instead".into(),
                    ));
                };
                // The walk ends at an empty page: a feed's total is no end
                // (Nexus reports the hits of the page it answers), nor is a
                // short page (a feed may answer fewer than it was asked for).
                {
                    let mut last = self
                        .last_search
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if skip > 0 && !ids.is_empty() && *last == ids {
                        return Err(SourceError::Invalid(format!(
                            "the feed's search answers the same page at {skip} as before it: it \
                             ignores skip; name the packages to import instead"
                        )));
                    }
                    last.clone_from(&ids);
                }
                let walked = u64::from(skip) + ids.len() as u64;
                let next = (!ids.is_empty()).then(|| walked.to_string());
                let found = self.expand(ctx, &ids, false, concurrency).await?;
                Ok(Page {
                    found,
                    next,
                    walked: Some(i64::try_from(walked).unwrap_or(i64::MAX)),
                })
            }
            (Target::Npm { registry, .. }, Listing::Search) => {
                let from = cursor.and_then(|c| c.parse::<u32>().ok()).unwrap_or(0);
                let Some(page) = registry.search("", from, NPM_PAGE).await? else {
                    return Err(SourceError::Invalid(
                        "the registry no longer offers a search; name the packages or scopes to \
                         import instead"
                            .into(),
                    ));
                };
                let names = page.names;
                {
                    let mut last = self
                        .last_search
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if from > 0 && !names.is_empty() && *last == names {
                        return Err(SourceError::Invalid(format!(
                            "the registry's search answers the same page at {from} as before it: \
                             it ignores from; name the packages or scopes to import instead"
                        )));
                    }
                    last.clone_from(&names);
                }
                let walked = u64::from(from) + names.len() as u64;
                let next = (!names.is_empty()).then(|| walked.to_string());
                // A package the search lists but the registry serves no
                // packument of is an item that fails: Nexus' search names a
                // scoped package without its scope.
                let found = self.expand(ctx, &names, true, concurrency).await?;
                Ok(Page {
                    found,
                    next,
                    walked: Some(i64::try_from(walked).unwrap_or(i64::MAX)),
                })
            }
            (Target::Npm { registry, .. }, Listing::All) => {
                let Some(names) = self.npm_all(registry).await? else {
                    return Err(SourceError::Invalid(
                        "the registry no longer serves /-/all; name the packages or scopes to \
                         import instead"
                            .into(),
                    ));
                };
                // The names are sorted: the cursor is the last one recorded.
                let start = cursor.map_or(0, |last| names.partition_point(|n| n.as_str() <= last));
                let end = (start + NPM_PAGE as usize).min(names.len());
                let page = &names[start..end];
                let next = page.last().filter(|_| end < names.len()).cloned();
                let found = self.expand(ctx, page, true, concurrency).await?;
                Ok(Page {
                    found,
                    next,
                    walked: None,
                })
            }
            (Target::Images { registry, source }, Listing::Catalog) => {
                let page = registry
                    .source_catalog(source, cursor, CATALOG_PAGE)
                    .await
                    .map_err(SourceError::of_image)?
                    .ok_or_else(|| {
                        SourceError::Invalid(
                            "the registry serves no catalog (/v2/_catalog); name the images to \
                             import instead"
                                .into(),
                        )
                    })?;
                let next = page.more.then(|| page.images.last().cloned()).flatten();
                let found = self.expand(ctx, &page.images, false, concurrency).await?;
                Ok(Page {
                    found,
                    next,
                    walked: None,
                })
            }
            (Target::Files { source }, Listing::Assets) => {
                let page = source.assets(cursor).await?;
                if page.next.is_some() && page.next.as_deref() == cursor {
                    return Err(SourceError::Invalid(format!(
                        "Nexus' asset listing answers the continuationToken {} again",
                        cursor.unwrap_or_default()
                    )));
                }
                Ok(Page {
                    found: page.files.into_iter().map(listed_file).collect(),
                    next: page.next,
                    walked: None,
                })
            }
            (Target::Files { source }, Listing::Directories) => {
                let walk = raw::Walk::parse(cursor)?;
                let page = source.directory(&walk.dir, walk.after.as_deref()).await?;
                let step = walk.step(page);
                if step.next.as_ref() == Some(&walk) {
                    return Err(SourceError::Invalid(format!(
                        "the listing of {:?} answers the same page after {:?} again",
                        walk.dir,
                        walk.after.unwrap_or_default()
                    )));
                }
                let mut found: Vec<Found> = step.files.into_iter().map(listed_file).collect();
                found.extend(step.refused.into_iter().map(|(dir, reason)| {
                    let error = format!(
                        "Forge refuses the directory ({reason}): nothing below it is copied"
                    );
                    file_item(
                        &dir,
                        ItemSource {
                            error: Some(error),
                            ..ItemSource::default()
                        },
                    )
                }));
                Ok(Page {
                    found,
                    next: step.next.map(|walk| walk.cursor()),
                    walked: None,
                })
            }
            (Target::Apt { source, .. }, Listing::Release) => self.apt_page(source, cursor).await,
            _ => Err(SourceError::Invalid(format!(
                "a {} repository's import does not walk a {}",
                ctx.repo.format,
                listing.as_str()
            ))),
        }
    }

    /// apt: the page after `cursor` ([`AptCursor`]) of the indexes the
    /// distribution's `Release` names, by component and architecture:
    /// [`APT_PAGE`] entries of an index at a time. The `Release` is read
    /// once a run, and so is each index; an index of a component Forge does
    /// not publish is an item that fails.
    async fn apt_page(
        &self,
        source: &AptSource,
        cursor: Option<&str>,
    ) -> Result<Page, SourceError> {
        use forge_format_apt::import as apt;
        let release = {
            let mut cached = self.apt_release.lock().await;
            match &*cached {
                Some(release) => release.clone(),
                None => {
                    let release = Arc::new(source.release().await?);
                    *cached = Some(release.clone());
                    release
                }
            }
        };
        let indexes = release.indexes();
        let cursor = cursor.and_then(AptCursor::parse);
        // The cursor's index, or (the source's `Release` changed since) the
        // first after where it would be.
        let position = match cursor.and_then(|c| c.key.rsplit_once('/')) {
            None => 0,
            Some(at) => indexes
                .iter()
                .position(|i| (i.component.as_str(), i.architecture.as_str()) >= at)
                .unwrap_or(indexes.len()),
        };
        let Some(index) = indexes.get(position) else {
            return Ok(Page {
                found: Vec::new(),
                next: None,
                walked: None,
            });
        };
        let key = index.key();
        let sha256 = index.files.first().map(|file| file.sha256.as_str());
        let offset = cursor.map_or(0, |c| c.offset_in(&key, sha256));
        let after = |position: usize| {
            indexes.get(position + 1).map(|next| {
                AptCursor {
                    key: &next.key(),
                    recorded: 0,
                    sha256: None,
                }
                .to_string()
            })
        };
        if let Some(problem) = apt::component_problem(&index.component) {
            return Ok(Page {
                found: vec![Found {
                    kind: "component",
                    name: format!("{}/binary-{}", index.component, index.architecture),
                    version: String::new(),
                    size: None,
                    published_at: None,
                    downloaded_at: None,
                    uploader: None,
                    source: ItemSource {
                        error: Some(problem),
                        ..ItemSource::default()
                    },
                }],
                next: after(position),
                walked: None,
            });
        }
        let entries = {
            let mut cached = self.apt_index.lock().await;
            match &*cached {
                Some((cached_key, entries)) if *cached_key == key => entries.clone(),
                _ => {
                    let entries = Arc::new(source.packages(&release, index).await?);
                    *cached = Some((key.clone(), entries.clone()));
                    entries
                }
            }
        };
        let start = offset.min(entries.len());
        let end = (start + APT_PAGE).min(entries.len());
        let found = entries[start..end]
            .iter()
            .map(|entry| deb_item(&index.component, entry))
            .collect();
        let next = if end < entries.len() {
            Some(
                AptCursor {
                    key: &key,
                    recorded: end,
                    sha256,
                }
                .to_string(),
            )
        } else {
            after(position)
        };
        Ok(Page {
            found,
            next,
            walked: None,
        })
    }

    /// The versions of the package ids `names`, or the tags of the images
    /// `names`, in their order. A name the source does not have is left
    /// out, or, when the import `named` it, found as missing. A name the
    /// source refuses or fails on (401, 403, 500, after the retries of a
    /// failure that may pass) is found as an item that fails with the
    /// reason, and the others are still read: one name does not fail the
    /// scan. Only a source that cannot be reached at all fails the page.
    async fn expand(
        &self,
        ctx: &Ctx,
        names: &[String],
        named: bool,
        concurrency: usize,
    ) -> Result<Vec<Found>, SourceError> {
        // The reads are made up front: futures do nothing until polled.
        let reads: Vec<_> = names
            .iter()
            .map(|name| self.expand_read(ctx, name, named, concurrency))
            .collect();
        let pages: Vec<Vec<Found>> = futures_util::stream::iter(reads)
            .buffered(concurrency)
            .try_collect()
            .await?;
        Ok(pages.into_iter().flatten().collect())
    }

    /// [`Run::expand_one`], retried; a failure on `name` that is not the
    /// source being unreachable is found as an item that fails.
    async fn expand_read(
        &self,
        ctx: &Ctx,
        name: &str,
        named: bool,
        concurrency: usize,
    ) -> Result<Vec<Found>, SourceError> {
        self.read_name(&ctx.target, name, || {
            self.expand_one(ctx, name, named, concurrency).boxed()
        })
        .await
    }

    /// `read` of the name `name`, retried; a failure that is not the source
    /// being unreachable is found as an item that fails.
    async fn read_name<'f>(
        &self,
        target: &Target,
        name: &str,
        read: impl FnMut() -> BoxFuture<'f, Result<Vec<Found>, SourceError>> + Send,
    ) -> Result<Vec<Found>, SourceError> {
        let what = format!("reading {name:?} at the source");
        match self.retried(&what, read).await {
            Ok(found) => Ok(found),
            Err(e @ SourceError::Unreachable(_)) => Err(e),
            Err(e) => {
                tracing::warn!(import = self.import.id, name, error = %self.shown(&e), "import: the source fails on a name");
                let error = format!("reading it at the source failed: {e}");
                Ok(vec![Found::failed(target, name, error)])
            }
        }
    }

    /// The versions of the package id `name`, the tags of the image `name`,
    /// or the file at the path `name`; for npm, the versions and dist-tags
    /// of the package `name`, or of every package of the scope `name`
    /// (`@acme`).
    async fn expand_one(
        &self,
        ctx: &Ctx,
        name: &str,
        named: bool,
        concurrency: usize,
    ) -> Result<Vec<Found>, SourceError> {
        match &ctx.target {
            Target::Packages { feed, .. } => package_versions(feed, name, named).await,
            Target::Images { registry, source } => image_tags(registry, source, name, named).await,
            Target::Files { source } => Ok(vec![named_file(source, name).await?]),
            // An apt import names nothing: `Release` lists every package.
            Target::Apt { .. } => Err(SourceError::Invalid(
                "an apt import copies what the source's Release lists; it names no packages".into(),
            )),
            Target::Npm { registry, .. } => {
                let Some(scope) = forge_format_npm::import::parse_scope(name) else {
                    return npm_package(registry, name, named).await;
                };
                let packages = self.npm_scope(registry, &scope).await?;
                if packages.is_empty() {
                    return Ok(vec![Found::missing(name)]);
                }
                let reads: Vec<_> = packages
                    .iter()
                    .map(|package| {
                        self.read_name(&ctx.target, package, || {
                            npm_package(registry, package, true).boxed()
                        })
                    })
                    .collect();
                let found: Vec<Vec<Found>> = futures_util::stream::iter(reads)
                    .buffered(concurrency)
                    .try_collect()
                    .await?;
                Ok(found.into_iter().flatten().collect())
            }
        }
    }

    /// What `/-/all` lists, read once a run; `None` when the registry does
    /// not serve it.
    async fn npm_all(
        &self,
        registry: &NpmRegistry,
    ) -> Result<Option<Arc<Vec<String>>>, SourceError> {
        let mut all = self.npm_all.lock().await;
        if let Some(all) = &*all {
            return Ok(all.clone());
        }
        let read = registry.all().await?.map(Arc::new);
        *all = Some(read.clone());
        Ok(read)
    }

    /// The packages of the scope `scope` (`@acme`): from `/-/all` where the
    /// registry serves it, otherwise from its search for the scope.
    async fn npm_scope(
        &self,
        registry: &NpmRegistry,
        scope: &str,
    ) -> Result<Vec<String>, SourceError> {
        let prefix = format!("{scope}/");
        match self.npm_all(registry).await? {
            Some(all) => Ok(all
                .iter()
                .filter(|name| name.starts_with(&prefix))
                .cloned()
                .collect()),
            None => registry.search_scope(scope).await,
        }
    }

    /// Copy the pending items: tags and versions first, then (Docker) the
    /// referrers their copies found, then (npm) the dist-tags, once their
    /// versions are in Forge.
    async fn copy(&self, ctx: &Ctx) -> Result<(), End> {
        let failures = AtomicUsize::new(0);
        let concurrency = self.import.concurrency.clamp(1, 16) as usize;
        for kind in ["component", "manifest", "tag", "file"] {
            let mut after = 0;
            loop {
                self.check().await?;
                let batch =
                    import_dao::pending_items(&self.state.pool, self.import.id, kind, after, BATCH)
                        .await
                        .map_err(db_failed)?;
                let Some(last) = batch.last() else {
                    break;
                };
                after = last.id;
                let mut copies = futures_util::stream::iter(batch)
                    .map(|item| self.copy_item(ctx, item))
                    .buffer_unordered(concurrency);
                // Once the run is to end (a cancel, a lost lease, too many
                // failures), the items in flight finish and the rest stay
                // pending.
                let mut end = None;
                let mut checked = std::time::Instant::now();
                while let Some(recorded) = copies.next().await {
                    let mut stop = match recorded {
                        Err(e) => Some(db_failed(e)),
                        Ok(Recorded::Done) => {
                            failures.store(0, Ordering::Relaxed);
                            None
                        }
                        Ok(Recorded::NotStarted) => None,
                        Ok(Recorded::Failed(error)) => (failures.fetch_add(1, Ordering::Relaxed)
                            + 1
                            >= MAX_CONSECUTIVE_FAILURES)
                            .then(|| {
                                End::Failed(format!(
                                    "{MAX_CONSECUTIVE_FAILURES} items in a row failed; the last: {error}"
                                ))
                            }),
                        Ok(Recorded::Conflict(conflict)) => Some(End::Failed(conflict)),
                    };
                    if end.is_none() && stop.is_none() && checked.elapsed() >= CHECK_INTERVAL {
                        checked = std::time::Instant::now();
                        stop = self.check().await.err();
                    }
                    if let (None, Some(stop)) = (&end, stop) {
                        self.stopping.store(true, Ordering::Relaxed);
                        end = Some(stop);
                    }
                }
                if let Some(end) = end {
                    return Err(end);
                }
            }
        }
        Ok(())
    }

    /// Copy one item and record what became of it.
    async fn copy_item(&self, ctx: &Ctx, item: ImportItem) -> sqlx::Result<Recorded> {
        if self.stopping.load(Ordering::Relaxed) {
            return Ok(Recorded::NotStarted);
        }
        let pool = &self.state.pool;
        let source: ItemSource = serde_json::from_value(item.source.clone()).unwrap_or_default();
        let copied = match &ctx.target {
            // A file's item has no version.
            Target::Files { source } => self.copy_file(ctx, source, &item).await,
            // A name the source failed on while the scan read it fails as
            // its item, and does not count towards the failures in a row
            // that stop an import.
            Target::Packages { .. } | Target::Npm { .. } | Target::Images { .. }
                if item.version.is_empty() && source.error.is_some() =>
            {
                Ok(copied("failed", source.error.clone(), 0))
            }
            Target::Apt {
                source: from,
                writer,
            } => self.copy_deb(ctx, from, writer, &item, &source).await,
            Target::Packages { .. } if item.version.is_empty() => {
                Err("the source has no package of this id".to_string())
            }
            Target::Npm { .. }
                if item.version.is_empty()
                    && forge_format_npm::import::parse_scope(&item.name).is_some() =>
            {
                Err("the source has no package of this scope".to_string())
            }
            Target::Npm { .. } if item.version.is_empty() => {
                Err("the source has no package of this name".to_string())
            }
            Target::Images { .. } if item.version.is_empty() => {
                Err("the source has no tag of this image".to_string())
            }
            Target::Packages { feed, writer } => {
                let copied = self
                    .copy_package(ctx, PackageSource::Feed(feed), writer, &item, &source)
                    .await;
                match copied {
                    Ok(copied) => {
                        self.carry_listing(ctx, writer, &item, &source, copied)
                            .await
                    }
                    Err(e) => Err(e),
                }
            }
            Target::Npm { filter, .. } if item.kind == "tag" => {
                self.copy_dist_tag(ctx, filter, &item, &source).await
            }
            Target::Npm {
                registry,
                writer,
                filter,
            } => {
                let copied = self
                    .copy_package(ctx, PackageSource::Npm(registry), writer, &item, &source)
                    .await;
                match copied {
                    Ok(copied) => {
                        self.carry_deprecation(ctx, filter, &item, &source, copied)
                            .await
                    }
                    Err(e) => Err(e),
                }
            }
            Target::Images { registry, source } => {
                self.copy_image(ctx, registry, source, &item).await
            }
        };
        match copied {
            Ok(Copied::NotReferrer) => {
                import_dao::drop_item(pool, item.id).await?;
                Ok(Recorded::Done)
            }
            Ok(Copied::Item {
                state,
                detail,
                bytes,
            }) => {
                import_dao::finish_item(
                    pool,
                    item.id,
                    state,
                    detail.as_deref(),
                    i64::try_from(bytes).unwrap_or(i64::MAX),
                )
                .await?;
                if state == "conflict" && self.import.on_conflict == "fail" {
                    return Ok(Recorded::Conflict(format!(
                        "{}: {}",
                        item_label(&item),
                        detail.unwrap_or_default()
                    )));
                }
                Ok(Recorded::Done)
            }
            Err(error) => {
                tracing::warn!(import = self.import.id, name = %item.name, version = %item.version, error = %self.shown(&error), "import item failed");
                import_dao::finish_item(pool, item.id, "failed", Some(&error), 0).await?;
                Ok(Recorded::Failed(format!("{}: {error}", item_label(&item))))
            }
        }
    }

    /// Copy a package version through the hosted write path.
    async fn copy_package(
        &self,
        ctx: &Ctx,
        from: PackageSource<'_>,
        writer: &HostedWrite,
        item: &ImportItem,
        source: &ItemSource,
    ) -> Result<Copied, String> {
        let overwrite = self.import.on_conflict == "overwrite";

        // Nothing is downloaded for a version Forge holds with the bytes
        // the feed lists, nor for a dry run (which decides from the
        // checksums alone).
        let stored = writer
            .package_sha512(ctx.repo.id, &item.name, &item.version)
            .await
            .map_err(|e| e.to_string())?;
        if let (Some(stored), Some(expected)) = (&stored, &source.sha512) {
            if stored == expected {
                return Ok(copied("identical", None, 0));
            }
        }
        if self.import.dry_run {
            return Ok(match (stored, &source.sha512) {
                (None, _) => copied("planned", None, 0),
                (Some(_), None) => copied(
                    "planned",
                    Some(format!(
                        "Forge has this version; the {} lists no SHA-512 to compare",
                        from.noun()
                    )),
                    0,
                ),
                (Some(_), Some(_)) if overwrite => copied(
                    "planned",
                    Some("would replace the version Forge has with other bytes".into()),
                    0,
                ),
                (Some(_), Some(_)) => conflict_item(),
            });
        }

        let (url, response) = match from {
            PackageSource::Feed(feed) => {
                let url = feed
                    .package_url(&item.name, &item.version)
                    .await
                    .map_err(|e| e.to_string())?;
                let response = feed.download(&url).await.map_err(|e| e.to_string())?;
                (url, response)
            }
            PackageSource::Npm(registry) => {
                let url = source
                    .tarball
                    .clone()
                    .ok_or("the registry names no tarball of this version")?;
                let response = registry.download(&url).await.map_err(|e| e.to_string())?;
                (url, response)
            }
        };
        if response.content_length().is_some_and(|l| l > ctx.limit) {
            return Err(WriteError::TooLarge { limit: ctx.limit }.to_string());
        }
        let body = response
            .bytes_stream()
            .map_err(|e| std::io::Error::other(e.without_url()));
        let staged = self
            .state
            .cas
            .stage(tokio_util::io::StreamReader::new(body), ctx.limit)
            .await
            .map_err(|e| WriteError::from(e).to_string())?;
        verify(&staged, &url, source, from).await?;
        let bytes = staged.size;
        let options = ImportOptions {
            overwrite,
            dry_run: false,
            published_at: item.published_at,
            downloaded_at: Some(item.downloaded_at.unwrap_or_else(Utc::now)),
            uploader: item.uploader.clone(),
            source: ctx.source.clone(),
            // The source listed this id and version and named the file: it
            // must be that package, or a feed could plant (and, with
            // overwrite, replace) another one.
            expected: Some((item.name.clone(), item.version.clone())),
            summary_fields: None,
        };
        let outcome = writer
            .import_staged(&ctx.repo.name, staged, ctx.limit, &options)
            .await
            .map_err(|e| e.to_string())?;
        Ok(match outcome {
            ImportOutcome::Created { .. } => copied("imported", None, bytes),
            ImportOutcome::Replaced { .. } => copied(
                "replaced",
                Some("replaced the version Forge had with other bytes".into()),
                bytes,
            ),
            ImportOutcome::Identical { .. } => copied("identical", None, bytes),
            ImportOutcome::Conflict { .. } => conflict_item(),
            ImportOutcome::Planned { .. } => copied("planned", None, bytes),
        })
    }

    /// What an earlier import of the repository recorded of `item` it
    /// copied or found identical ([`import_dao::earlier_source`]).
    async fn earlier(&self, ctx: &Ctx, item: &ImportItem) -> Result<Option<ItemSource>, String> {
        let earlier = import_dao::earlier_source(
            &self.state.pool,
            ctx.repo.id,
            self.import.id,
            &item.kind,
            &item.name,
            &item.version,
        )
        .await
        .map_err(|e| format!("database error: {e}"))?;
        Ok(earlier.map(|source| serde_json::from_value(source).unwrap_or_default()))
    }

    /// npm: bring a copied version's deprecation along (`outcome`: what became
    /// of its bytes). A version Forge holds with these bytes takes the
    /// source's deprecation where Forge gives none, or the one an earlier
    /// import gave; a deprecation Forge gives otherwise is a conflict
    /// (replaced with `overwrite`).
    async fn carry_deprecation(
        &self,
        ctx: &Ctx,
        filter: &PackageFilter,
        item: &ImportItem,
        source: &ItemSource,
        outcome: Copied,
    ) -> Result<Copied, String> {
        let Copied::Item {
            state,
            detail,
            bytes,
        } = outcome
        else {
            return Ok(outcome);
        };
        // A version that stays out of Forge (a conflict skipped) keeps
        // Forge's; one a dry run plans is not there yet.
        if !matches!(state, "imported" | "replaced" | "identical") {
            return Ok(Copied::Item {
                state,
                detail,
                bytes,
            });
        }
        let db = |e: sqlx::Error| format!("database error: {e}");
        let pool = &self.state.pool;
        let Some(current) =
            component_dao::deprecation(pool, ctx.repo.id, &item.name, &item.version)
                .await
                .map_err(db)?
        else {
            return Ok(Copied::Item {
                state,
                detail,
                bytes,
            });
        };
        let wanted = source.deprecated.clone();
        if current == wanted {
            return Ok(Copied::Item {
                state,
                detail,
                bytes,
            });
        }
        let own = match self.earlier(ctx, item).await? {
            Some(earlier) => earlier.deprecated == current,
            None => current.is_none(),
        };
        let overwrite = self.import.on_conflict == "overwrite";
        if !(own || overwrite || state == "replaced") {
            let conflict = match (&current, &wanted) {
                (Some(current), Some(wanted)) => format!(
                    "Forge deprecates this version ({current:?}); the source deprecates it \
                     otherwise ({wanted:?})"
                ),
                (Some(current), None) => {
                    format!("Forge deprecates this version ({current:?}); the source does not")
                }
                (None, _) => format!(
                    "the source deprecates this version ({:?}); Forge no longer does",
                    wanted.unwrap_or_default()
                ),
            };
            return Ok(copied("conflict", Some(conflict), bytes));
        }
        if !filter.allows(&item.name) {
            return Err(
                "the package selectors of the administrator who started the import do not \
                 allow deprecating this package"
                    .into(),
            );
        }
        let said = match &wanted {
            Some(message) => format!("deprecated: {message}"),
            None => "no longer deprecated".to_string(),
        };
        if self.import.dry_run {
            return Ok(copied(state, Some(format!("would be {said}")), bytes));
        }
        component_dao::set_deprecation(
            pool,
            ctx.repo.id,
            &item.name,
            &item.version,
            wanted.as_deref(),
        )
        .await
        .map_err(db)?;
        Ok(copied(state, Some(detail.unwrap_or(said)), bytes))
    }

    /// NuGet: bring a copied version's listing along (`outcome`: what became
    /// of its bytes). A version the source unlists is unlisted in Forge. A
    /// version Forge holds with these bytes takes the source's listing where
    /// Forge lists it, or where an earlier import gave it what Forge has; a
    /// listing set in Forge otherwise is a conflict (followed with
    /// `overwrite`).
    async fn carry_listing(
        &self,
        ctx: &Ctx,
        writer: &HostedWrite,
        item: &ImportItem,
        source: &ItemSource,
        outcome: Copied,
    ) -> Result<Copied, String> {
        let Copied::Item {
            state,
            detail,
            bytes,
        } = outcome
        else {
            return Ok(outcome);
        };
        let unchanged = || {
            Ok(Copied::Item {
                state,
                detail: detail.clone(),
                bytes,
            })
        };
        // A version that stays out of Forge (a conflict skipped) keeps
        // Forge's listing; one a dry run plans is not there yet.
        if !matches!(state, "imported" | "replaced" | "identical") {
            return unchanged();
        }
        let Some(current) = writer
            .package_listed(ctx.repo.id, &item.name, &item.version)
            .await
            .map_err(|e| e.to_string())?
        else {
            return unchanged();
        };
        let wanted = source.listed;
        if current == wanted {
            return unchanged();
        }
        // A version just created or replaced takes the source's listing; one
        // Forge held takes it where Forge's is the default (listed) or the
        // one an earlier import gave it.
        let own = match self.earlier(ctx, item).await? {
            Some(earlier) => earlier.listed == current,
            None => current,
        };
        let overwrite = self.import.on_conflict == "overwrite";
        if !(own || overwrite || matches!(state, "imported" | "replaced")) {
            let conflict = if current {
                "Forge lists this version; the source unlists it"
            } else {
                "Forge unlists this version; the source lists it"
            };
            return Ok(copied("conflict", Some(conflict.into()), bytes));
        }
        let said = if wanted { "relisted" } else { "unlisted" };
        if self.import.dry_run {
            return Ok(copied(state, Some(format!("would be {said}")), bytes));
        }
        let done = if wanted {
            writer
                .relist(&ctx.repo.name, &item.name, &item.version)
                .await
        } else {
            writer
                .delete_component(&ctx.repo.name, &item.name, &item.version, false)
                .await
        }
        .map_err(|e| e.to_string())?;
        if done == DeleteOutcome::NotFound {
            return Err(format!(
                "the package selectors of the administrator who started the import do not \
                 allow this version to be {said}"
            ));
        }
        Ok(copied(
            state,
            Some(detail.unwrap_or_else(|| said.to_string())),
            bytes,
        ))
    }

    /// npm: set a dist-tag (`item.version`) of the package `item.name` to
    /// the version the source points it at, once that version is in Forge.
    /// A tag Forge points at another version is a conflict, unless an
    /// earlier import pointed it there: then it moves with the source.
    async fn copy_dist_tag(
        &self,
        ctx: &Ctx,
        filter: &PackageFilter,
        item: &ImportItem,
        source: &ItemSource,
    ) -> Result<Copied, String> {
        let db = |e: sqlx::Error| format!("database error: {e}");
        let pool = &self.state.pool;
        let tag = &item.version;
        let target = source
            .target
            .as_deref()
            .ok_or("the source names no version for this dist-tag")?;
        if !crate::formats::valid_tag(tag) {
            return Err(format!("{tag:?} is no dist-tag Forge stores"));
        }
        let tags = tag_dao::tags(pool, ctx.repo.id, &item.name)
            .await
            .map_err(db)?;
        let current = tags.get(tag);
        if current.map(String::as_str) == Some(target) {
            return Ok(copied("identical", Some(format!("points at {target}")), 0));
        }
        if let Some(current) = current {
            let own = self
                .earlier(ctx, item)
                .await?
                .is_some_and(|earlier| earlier.target.as_ref() == Some(current));
            if !own && self.import.on_conflict != "overwrite" {
                return Ok(copied(
                    "conflict",
                    Some(format!(
                        "Forge points it at {current}; the source at {target}"
                    )),
                    0,
                ));
            }
        }
        if !filter.allows(&item.name) {
            return Err(
                "the package selectors of the administrator who started the import do not \
                 allow tagging this package"
                    .into(),
            );
        }
        if self.import.dry_run {
            return Ok(copied(
                "planned",
                Some(match current {
                    Some(current) => format!("would move it from {current} to {target}"),
                    None => format!("would point it at {target}"),
                }),
                0,
            ));
        }
        if component_dao::find_component(pool, ctx.repo.id, &item.name, target)
            .await
            .map_err(db)?
            .is_none()
        {
            return Err(format!("version {target} is not in Forge"));
        }
        tag_dao::set_tag(pool, ctx.repo.id, &item.name, tag, target)
            .await
            .map_err(db)?;
        Ok(match current {
            Some(current) => copied(
                "replaced",
                Some(format!("moved from {current} to {target}")),
                0,
            ),
            None => copied("imported", Some(format!("points at {target}")), 0),
        })
    }

    /// apt: copy a `.deb` through the hosted write path, under the component
    /// its index is of. A version Forge holds with the SHA-256 the index
    /// lists is `identical` without a download, and one it holds with
    /// another SHA-256 a conflict (unless the import overwrites); a dry run
    /// decides from the index alone. Otherwise the package is downloaded
    /// from the import's URL and its `Filename`, checked against the size
    /// and digests the index lists, and must be the package and version the
    /// index names.
    async fn copy_deb(
        &self,
        ctx: &Ctx,
        from: &AptSource,
        writer: &HostedWrite,
        item: &ImportItem,
        listed: &ItemSource,
    ) -> Result<Copied, String> {
        // An entry Forge cannot copy says nothing of the source: it fails
        // as its item, and does not count towards the failures in a row.
        if let Some(error) = &listed.error {
            return Ok(copied("failed", Some(error.clone()), 0));
        }
        let (Some(filename), Some(expected)) = (&listed.filename, &listed.sha256) else {
            return Err("the index names no Filename or SHA256 for this package".into());
        };
        if let Some(size) = item.size.filter(|&size| size as u64 > ctx.limit) {
            return Err(format!(
                "the package is {size} bytes, more than the repository's upload limit of {} bytes",
                ctx.limit
            ));
        }
        let overwrite = self.import.on_conflict == "overwrite";
        let stored = writer
            .package_sha256(ctx.repo.id, &item.name, &item.version)
            .await
            .map_err(|e| e.to_string())?;
        match &stored {
            Some(stored) if stored == expected => return Ok(copied("identical", None, 0)),
            Some(_) if !overwrite => return Ok(conflict_item()),
            _ => {}
        }
        if self.import.dry_run {
            return Ok(copied(
                "planned",
                stored
                    .is_some()
                    .then(|| "would replace the version Forge has with other bytes".into()),
                0,
            ));
        }

        let url = from.file_url(filename).unwrap_or_else(|| filename.clone());
        let Some(response) = from.download(filename).await.map_err(|e| e.to_string())? else {
            return Err(format!("the source has no package at {url}"));
        };
        if response.content_length().is_some_and(|l| l > ctx.limit) {
            return Err(WriteError::TooLarge { limit: ctx.limit }.to_string());
        }
        let body = response
            .bytes_stream()
            .map_err(|e| std::io::Error::other(e.without_url()));
        let staged = self
            .state
            .cas
            .stage(tokio_util::io::StreamReader::new(body), ctx.limit)
            .await
            .map_err(|e| WriteError::from(e).to_string())?;
        if let Some(size) = item
            .size
            .filter(|&size| u64::try_from(size).ok() != Some(staged.size))
        {
            return Err(format!(
                "the download of {url} is {} bytes; the index lists {size}",
                staged.size
            ));
        }
        if staged.sha256 != *expected {
            return Err(format!(
                "the download of {url} does not match the SHA-256 the index lists for it"
            ));
        }
        if listed
            .sha512
            .as_ref()
            .is_some_and(|sha512| *sha512 != staged.sha512_base64)
        {
            return Err(format!(
                "the download of {url} does not match the SHA-512 the index lists for it"
            ));
        }
        let bytes = staged.size;
        let summary_fields = listed.component.as_ref().map(|component| {
            serde_json::Map::from_iter([(
                "component".to_string(),
                serde_json::Value::String(component.clone()),
            )])
        });
        let options = ImportOptions {
            overwrite,
            dry_run: false,
            published_at: item.published_at,
            downloaded_at: Some(item.downloaded_at.unwrap_or_else(Utc::now)),
            uploader: item.uploader.clone(),
            source: ctx.source.clone(),
            // The index names the package at its Filename: it must be that
            // package.
            expected: Some((item.name.clone(), item.version.clone())),
            summary_fields,
        };
        let outcome = writer
            .import_staged(&ctx.repo.name, staged, ctx.limit, &options)
            .await
            .map_err(|e| e.to_string())?;
        Ok(match outcome {
            ImportOutcome::Created { .. } => copied("imported", None, bytes),
            ImportOutcome::Replaced { .. } => copied(
                "replaced",
                Some("replaced the version Forge had with other bytes".into()),
                bytes,
            ),
            ImportOutcome::Identical { .. } => copied("identical", None, bytes),
            ImportOutcome::Conflict { .. } => conflict_item(),
            ImportOutcome::Planned { .. } => copied("planned", None, bytes),
        })
    }

    /// Copy a raw file through the file store. A file Forge holds with the
    /// SHA-256 the source lists is `identical` without a download, and one
    /// it holds with another SHA-256 a conflict (unless the import
    /// overwrites); a dry run decides from the listing alone. Otherwise the
    /// file is downloaded from the import's URL and its path, checked
    /// against its size and every checksum listed, and stored.
    async fn copy_file(
        &self,
        ctx: &Ctx,
        source: &RawSource,
        item: &ImportItem,
    ) -> Result<Copied, String> {
        let listed: ItemSource = serde_json::from_value(item.source.clone()).unwrap_or_default();
        // A path Forge refuses, or a file the source does not have, says
        // nothing of the source: it fails as its item and does not count
        // towards the failures in a row that stop an import.
        if let Some(error) = listed.error {
            return Ok(copied("failed", Some(error), 0));
        }
        let path = item.name.as_str();
        let files = Files {
            state: self.state,
            principal: ctx.principal.clone(),
        };
        if let Some(refused) = file_store::import_refusal(&files, &ctx.repo, path).await {
            return Err(refused.message());
        }
        if let Some(size) = item.size.filter(|&size| size as u64 > ctx.limit) {
            return Err(format!(
                "the file is {size} bytes, more than the repository's upload limit of {} bytes",
                ctx.limit
            ));
        }
        let overwrite = self.import.on_conflict == "overwrite";
        let stored = raw_dao::find(&self.state.pool, ctx.repo.id, path)
            .await
            .map_err(|e| format!("database error: {e}"))?;
        if let (Some(stored), Some(expected)) = (&stored, &listed.sha256) {
            if stored.blob_sha256 == *expected {
                return Ok(copied("identical", None, 0));
            }
            if !overwrite {
                return Ok(file_conflict());
            }
        }
        if self.import.dry_run {
            return Ok(match (&stored, &listed.sha256) {
                _ if listed.missing => copied("failed", Some(NO_FILE.into()), 0),
                (None, _) => copied("planned", None, 0),
                (Some(_), None) => copied(
                    "planned",
                    Some("Forge has this file; the source lists no SHA-256 to compare".into()),
                    0,
                ),
                (Some(_), Some(_)) => copied(
                    "planned",
                    Some("would replace the file Forge has with other bytes".into()),
                    0,
                ),
            });
        }

        let url = source.file_url(path);
        let Some(response) = source.download(path).await.map_err(|e| e.to_string())? else {
            return Ok(copied("failed", Some(NO_FILE.into()), 0));
        };
        if response.content_length().is_some_and(|l| l > ctx.limit) {
            return Err(WriteError::TooLarge { limit: ctx.limit }.to_string());
        }
        let declared = listed.content_type.clone().or_else(|| {
            response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        });
        let body = response
            .bytes_stream()
            .map_err(|e| std::io::Error::other(e.without_url()));
        let staged = file_store::stage(&files, body, ctx.limit)
            .await
            .map_err(|e| e.message())?;
        verify_file(&staged, item.size, &listed, &url)?;
        let bytes = staged.blob.size;
        let imported = file_store::import(
            &files,
            &ctx.repo,
            staged,
            &ImportedFile {
                path,
                declared: declared.as_deref(),
                overwrite,
                uploaded_at: item.published_at,
                downloaded_at: Some(item.downloaded_at.unwrap_or_else(Utc::now)),
                uploader: item.uploader.as_deref(),
                source: &ctx.source,
            },
        )
        .await
        .map_err(|e| e.message())?;
        Ok(match imported {
            Imported::Created => copied("imported", None, bytes),
            Imported::Replaced => copied(
                "replaced",
                Some("replaced the file Forge had with other bytes".into()),
                bytes,
            ),
            Imported::Identical => copied("identical", None, bytes),
            Imported::Conflict => copied(
                "conflict",
                Some("Forge has other bytes at this path".into()),
                bytes,
            ),
        })
    }

    /// Copy a Docker tag (`component`) or referrer (`manifest`) through the
    /// registry, and record the referrers the source lists for it.
    async fn copy_image(
        &self,
        ctx: &Ctx,
        registry: &Registry,
        from: &ImportSource,
        item: &ImportItem,
    ) -> Result<Copied, String> {
        let options = ImageImportOptions {
            principal: ctx.principal.clone(),
            overwrite: self.import.on_conflict == "overwrite",
            dry_run: self.import.dry_run,
            published_at: item.published_at,
            downloaded_at: Some(item.downloaded_at.unwrap_or_else(Utc::now)),
            uploader: item.uploader.clone(),
            source: ctx.source.clone(),
        };
        let imported = if item.kind == "manifest" {
            registry
                .import_referrer(&ctx.repo, from, &item.name, &item.version, &options)
                .await
        } else {
            registry
                .import_tag(&ctx.repo, from, &item.name, &item.version, None, &options)
                .await
        }
        .map_err(|e| e.message())?;
        let bytes = imported.bytes_copied;
        // Its referrers come along unless it stays out of Forge.
        let held = matches!(
            imported.outcome,
            ImageOutcome::Created
                | ImageOutcome::Replaced { .. }
                | ImageOutcome::Identical
                | ImageOutcome::Planned { .. }
        );
        if let (true, Some(digest)) = (held, &imported.digest) {
            self.record_referrers(registry, from, &item.name, digest)
                .await
                .map_err(|e| format!("copied, but listing its referrers failed: {e}"))?;
        }
        Ok(match imported.outcome {
            ImageOutcome::Created => copied("imported", imported.digest, bytes),
            ImageOutcome::Replaced { previous } => {
                copied("replaced", Some(format!("moved from {previous}")), bytes)
            }
            ImageOutcome::Identical => copied("identical", imported.digest, bytes),
            ImageOutcome::Conflict {
                existing,
                immutable,
            } => copied(
                "conflict",
                Some(if immutable {
                    format!("the tag points at {existing} in Forge, and tags are immutable there")
                } else {
                    format!("the tag points at {existing} in Forge")
                }),
                bytes,
            ),
            ImageOutcome::Planned { replaces } => copied(
                "planned",
                replaces.then(|| "would move the tag Forge has".to_string()),
                bytes,
            ),
            ImageOutcome::NotReferrer => Copied::NotReferrer,
        })
    }

    /// Record the referrers the source's referrers API lists for the
    /// manifest `digest` of `image` as items, copied after the tags. A
    /// source without the API lists none.
    async fn record_referrers(
        &self,
        registry: &Registry,
        from: &ImportSource,
        image: &str,
        digest: &str,
    ) -> Result<(), String> {
        let Some(referrers) = registry
            .source_referrers(from, image, digest)
            .await
            .map_err(|e| e.message())?
        else {
            return Ok(());
        };
        if referrers.is_empty() {
            return Ok(());
        }
        let source = serde_json::json!({});
        let items: Vec<NewItem<'_>> = referrers
            .iter()
            .map(|referrer| NewItem {
                kind: "manifest",
                name: image,
                version: &referrer.digest,
                size: i64::try_from(referrer.size).ok(),
                published_at: None,
                downloaded_at: None,
                uploader: None,
                source: &source,
            })
            .collect();
        let recorded = async {
            let mut tx = forge_db::begin(&self.state.pool).await?;
            import_dao::insert_items(&mut tx, self.import.id, &items).await?;
            tx.commit().await
        };
        recorded.await.map_err(|e| format!("database error: {e}"))
    }
}

/// The file at the named `path`: what a `HEAD` says of it, and the SHA-256
/// of its `.sha256` sidecar, where the source serves one. A file the source
/// does not have is found as one that fails.
async fn named_file(source: &RawSource, path: &str) -> Result<Found, SourceError> {
    let Some(head) = source.head(path).await? else {
        return Ok(file_item(
            path,
            ItemSource {
                missing: true,
                ..ItemSource::default()
            },
        ));
    };
    let sha256 = source.sidecar(path).await?;
    Ok(listed_file(raw::Listed {
        path: path.to_string(),
        size: head.size,
        content_type: head.content_type,
        sidecar: sha256.is_some(),
        sha256,
        created: head.last_modified,
        ..raw::Listed::default()
    }))
}

/// A file a raw source lists, as an item: a path Forge refuses fails as its
/// item, with the reason; a time at the epoch (a file unpacked without its
/// times) is none; Nexus' SHA-512 is kept in base64, as the store keeps it.
fn listed_file(listed: raw::Listed) -> Found {
    let error = files::validate_path(&listed.path).err().map(|e| {
        let reason = e.to_string();
        format!(
            "Forge refuses the path: {}",
            reason.trim_start_matches("invalid path: ")
        )
    });
    let after_epoch = |t: &DateTime<Utc>| t.timestamp() > 86_400;
    Found {
        kind: "file",
        name: item_path(&listed.path),
        version: String::new(),
        size: listed.size.and_then(|s| i64::try_from(s).ok()),
        published_at: listed.created.filter(after_epoch),
        downloaded_at: listed.downloaded.filter(after_epoch),
        uploader: listed.uploader,
        source: ItemSource {
            sha512: listed
                .sha512
                .and_then(|hex| hex::decode(hex).ok())
                .map(|bytes| base64::engine::general_purpose::STANDARD.encode(bytes)),
            sha256: listed.sha256,
            sha1: listed.sha1,
            sidecar: listed.sidecar,
            content_type: listed.content_type,
            error,
            ..ItemSource::default()
        },
    }
}

/// A file (or directory) of a raw source the source lists nothing of: one
/// that fails (its `error`), or a named file it did not have (`missing`).
fn file_item(path: &str, source: ItemSource) -> Found {
    Found {
        kind: "file",
        name: item_path(path),
        version: String::new(),
        size: None,
        published_at: None,
        downloaded_at: None,
        uploader: None,
        source,
    }
}

/// An entry of an apt `Packages` index of `component`, as an item: the
/// package id and version Forge stores it under, its size, `Filename` and
/// digests, and why it cannot be copied, if it cannot. apt's indexes carry
/// no publish time.
fn deb_item(component: &str, entry: &forge_format_apt::import::Entry) -> Found {
    Found {
        kind: "component",
        name: entry.id(),
        version: entry.normalized_version(),
        size: entry.size.and_then(|s| i64::try_from(s).ok()),
        published_at: None,
        downloaded_at: None,
        uploader: None,
        source: ItemSource {
            sha256: entry.sha256.clone(),
            sha512: entry
                .sha512
                .as_ref()
                .and_then(|hex| hex::decode(hex).ok())
                .map(|bytes| base64::engine::general_purpose::STANDARD.encode(bytes)),
            filename: Some(entry.filename.clone()),
            component: Some(component.to_string()),
            error: entry.problem(),
            ..ItemSource::default()
        },
    }
}

/// A source's path as an item names it: as it is, unless Forge refuses it
/// (and the item fails): then its control characters escaped (a database
/// text holds no NUL) and cut to the longest path Forge stores.
fn item_path(path: &str) -> String {
    if files::validate_path(path).is_ok() {
        return path.to_string();
    }
    let mut out = String::new();
    for c in path.chars() {
        if out.len() >= files::MAX_PATH_BYTES {
            out.push('…');
            break;
        }
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// Every version the feed lists of the package `id`, with what its
/// registration says of each. A package the feed does not know is left
/// out, or found as missing when the import `named` it.
async fn package_versions(feed: &Feed, id: &str, named: bool) -> Result<Vec<Found>, SourceError> {
    let versions = feed.versions(id).await?.unwrap_or_default();
    if versions.is_empty() {
        return Ok(if named {
            vec![Found::missing(id)]
        } else {
            Vec::new()
        });
    }
    // The registration is best effort: without it, a version has no
    // publish time and no checksum.
    let metadata = match feed.metadata(id, &versions).await {
        Ok(metadata) => metadata,
        Err(e) if e.is_transient() => return Err(e),
        Err(e) => {
            tracing::warn!(id, error = %feed.urls().text(&e.to_string()), "import: the feed's registration is unreadable");
            Vec::new()
        }
    };
    let metadata: HashMap<String, VersionMetadata> = metadata
        .into_iter()
        .map(|m| (m.version.to_lowercase(), m))
        .collect();
    Ok(versions
        .into_iter()
        .map(|version| {
            let meta = metadata.get(&version.to_lowercase());
            Found::component(
                id,
                version,
                meta.and_then(|m| published_at(m.published.as_deref())),
                ItemSource {
                    sha512: meta.and_then(|m| m.sha512.clone()),
                    // A version the registration does not have (or one
                    // that cannot be read) counts as listed.
                    listed: meta.is_none_or(|m| m.listed),
                    ..ItemSource::default()
                },
            )
        })
        .collect())
}

/// Every version of the npm package `name` at the registry, with its
/// checksums, publish time, deprecation and tarball, and its dist-tags. A
/// package the registry does not have (or has no version of) is left out,
/// or found as missing when `named`.
async fn npm_package(
    registry: &NpmRegistry,
    name: &str,
    named: bool,
) -> Result<Vec<Found>, SourceError> {
    let package = registry
        .package(name)
        .await?
        .filter(|p| !p.releases.is_empty());
    let Some(package) = package else {
        return Ok(if named {
            vec![Found::missing(name)]
        } else {
            Vec::new()
        });
    };
    let mut found: Vec<Found> = Vec::with_capacity(package.releases.len());
    for release in &package.releases {
        found.push(Found::component(
            &package.name,
            release.version.clone(),
            release.published,
            ItemSource {
                sha512: release.sha512(),
                integrity: release.integrity.clone(),
                shasum: release.shasum.clone(),
                tarball: registry.tarball_url(&package.name, &release.file),
                deprecated: release.deprecated.clone(),
                ..ItemSource::default()
            },
        ));
    }
    for (tag, version) in &package.dist_tags {
        found.push(Found {
            kind: "tag",
            ..Found::component(
                &package.name,
                tag.clone(),
                None,
                ItemSource {
                    target: Some(version.clone()),
                    ..ItemSource::default()
                },
            )
        });
    }
    Ok(found)
}

/// Every tag of `image` at the source. An image the source does not have
/// (or has no tag of) is left out, or found as missing when the import
/// `named` it.
async fn image_tags(
    registry: &Registry,
    source: &ImportSource,
    image: &str,
    named: bool,
) -> Result<Vec<Found>, SourceError> {
    let mut found = Vec::new();
    let mut last: Option<String> = None;
    loop {
        let page = registry
            .source_tags(source, image, last.as_deref(), TAGS_PAGE)
            .await
            .map_err(SourceError::of_image)?;
        let Some(page) = page else {
            break;
        };
        let more = page.more && !page.tags.is_empty();
        last = page.tags.last().cloned().or(last);
        found.extend(
            page.tags
                .into_iter()
                .map(|tag| Found::component(image, tag, None, ItemSource::default())),
        );
        if !more {
            break;
        }
    }
    if found.is_empty() && named {
        found.push(Found::missing(image));
    }
    Ok(found)
}

/// A publish time from a feed's registration. nuget.org gives an unlisted
/// version `1900-01-01`: no publish time.
fn published_at(published: Option<&str>) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(published?)
        .ok()
        .map(|t| t.with_timezone(&Utc))
        .filter(|t| t.year() > 1900)
}

fn copied(state: &'static str, detail: Option<String>, bytes: u64) -> Copied {
    Copied::Item {
        state,
        detail,
        bytes,
    }
}

fn conflict_item() -> Copied {
    copied(
        "conflict",
        Some("Forge has other bytes for this version".into()),
        0,
    )
}

/// An item as an error names it: a package version or image tag, or a
/// file's path.
fn item_label(item: &ImportItem) -> String {
    if item.version.is_empty() {
        item.name.clone()
    } else {
        format!("{} {}", item.name, item.version)
    }
}

/// Why a file the source does not have fails.
const NO_FILE: &str = "the source has no file at this path";

fn file_conflict() -> Copied {
    copied(
        "conflict",
        Some("Forge has other bytes at this path".into()),
        0,
    )
}

/// Check a downloaded file against the size and every checksum the source
/// lists for it (Nexus: SHA-512, SHA-256 and SHA-1; another Forge: SHA-256;
/// a named file: its `.sha256` sidecar).
fn verify_file(
    staged: &file_store::Staged,
    size: Option<i64>,
    listed: &ItemSource,
    url: &str,
) -> Result<(), String> {
    let blob = &staged.blob;
    if let Some(size) = size.filter(|&size| u64::try_from(size).ok() != Some(blob.size)) {
        return Err(format!(
            "the download of {url} is {} bytes; the source lists {size}",
            blob.size
        ));
    }
    let checks = [
        (
            "SHA-512",
            listed.sha512.as_deref(),
            blob.sha512_base64.as_str(),
        ),
        ("SHA-256", listed.sha256.as_deref(), blob.sha256.as_str()),
        ("SHA-1", listed.sha1.as_deref(), staged.sha1.as_str()),
    ];
    for (name, expected, actual) in checks {
        if expected.is_some_and(|expected| expected != actual) {
            let whose = if name == "SHA-256" && listed.sidecar {
                "its .sha256 sidecar holds"
            } else {
                "the source lists for it"
            };
            return Err(format!(
                "the download of {url} does not match the {name} {whose}"
            ));
        }
    }
    Ok(())
}

/// Check a staged download against the SHA-512 the source (`from`, the feed
/// or the registry) lists for it, or, for an npm tarball listed without one,
/// against its `dist.integrity` and `dist.shasum`. An npm tarball the
/// registry lists no checksum for at all is refused, as
/// [`Digests::verify`](forge_format_npm::integrity::Digests::verify) refuses
/// it; a feed's package may come without one (Nexus lists none).
async fn verify(
    staged: &StagedBlob,
    url: &str,
    source: &ItemSource,
    from: PackageSource<'_>,
) -> Result<(), String> {
    let lister = from.noun();
    if let Some(expected) = &source.sha512 {
        if *expected != staged.sha512_base64 {
            return Err(format!(
                "the download of {url} does not match the SHA-512 the {lister} lists for it"
            ));
        }
        return Ok(());
    }
    let listed = |s: &Option<String>| s.as_deref().is_some_and(|s| !s.trim().is_empty());
    if !listed(&source.integrity) && !listed(&source.shasum) {
        return match from {
            PackageSource::Feed(_) => Ok(()),
            PackageSource::Npm(_) => Err(format!(
                "the {lister} lists no checksum for it (neither dist.integrity nor dist.shasum)"
            )),
        };
    }
    let path = staged.read_path();
    let digests = tokio::task::spawn_blocking(move || {
        std::fs::File::open(path).and_then(forge_format_npm::integrity::Digests::of)
    })
    .await
    .map_err(|e| format!("checking the download: {e}"))?
    .map_err(|e| format!("checking the download: {e}"))?;
    digests
        .verify(source.integrity.as_deref(), source.shasum.as_deref())
        .map_err(|e| format!("the download of {url} does not match the {lister}'s checksums: {e}"))
}

/// Where a package version is copied from.
#[derive(Clone, Copy)]
enum PackageSource<'a> {
    Feed(&'a Feed),
    Npm(&'a NpmRegistry),
}

impl PackageSource<'_> {
    /// What the source is called in a message.
    fn noun(self) -> &'static str {
        match self {
            PackageSource::Feed(_) => "feed",
            PackageSource::Npm(_) => "registry",
        }
    }
}

/// Aborts the wrapped task when dropped.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Renew the lease every third of its length until aborted; flags `lost`
/// and stops once the lease is gone.
fn spawn_heartbeat(
    pool: sqlx::PgPool,
    id: i64,
    run_id: Uuid,
    lost: Arc<AtomicBool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs((LEASE_SECONDS / 3) as u64));
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let renewed = match forge_db::db_now(&pool).await {
                Ok(now) => {
                    import_dao::renew_lease(
                        &pool,
                        id,
                        run_id,
                        now + chrono::Duration::seconds(LEASE_SECONDS),
                    )
                    .await
                }
                Err(e) => Err(e),
            };
            match renewed {
                Ok(true) => {}
                Ok(false) => {
                    lost.store(true, Ordering::Relaxed);
                    return;
                }
                Err(e) => {
                    tracing::warn!(import = id, error = %e, "import lease renewal failed")
                }
            }
        }
    })
}

fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic payload".to_string())
}

/// The password an import is created or resumed with, if any.
pub fn password_secret(password: Option<String>) -> Option<PlaintextSecret> {
    password
        .filter(|p| !p.is_empty())
        .map(PlaintextSecret::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_apt_cursor_continues_in_the_index_it_was_read_from_alone() {
        let (this, other) = ("a".repeat(64), "b".repeat(64));
        let stored = format!("non-free/firmware/amd64 1000@{this}");
        let cursor = AptCursor::parse(&stored).unwrap();
        assert_eq!(cursor.to_string(), stored);
        assert_eq!(
            cursor.offset_in("non-free/firmware/amd64", Some(&this)),
            1000
        );
        // Another content, another index.
        assert_eq!(cursor.offset_in("non-free/firmware/amd64", Some(&other)), 0);
        assert_eq!(cursor.offset_in("non-free/firmware/arm64", Some(&this)), 0);

        // The start of an index, and a cursor 2.2 stored.
        for (stored, recorded) in [("main/amd64 0", 0), ("main/amd64 1000", 1000)] {
            let cursor = AptCursor::parse(stored).unwrap();
            assert_eq!((cursor.key, cursor.recorded), ("main/amd64", recorded));
            assert_eq!(cursor.to_string(), stored);
            assert_eq!(cursor.offset_in("main/amd64", Some(&this)), 0);
        }
    }

    #[test]
    fn a_nuget_placeholder_date_is_no_publish_time() {
        assert_eq!(published_at(Some("1900-01-01T00:00:00+00:00")), None);
        assert_eq!(published_at(Some("not a date")), None);
        assert_eq!(published_at(None), None);
        assert_eq!(
            published_at(Some("2024-05-06T07:08:09.123+02:00")),
            Some("2024-05-06T05:08:09.123Z".parse().unwrap())
        );
    }

    #[test]
    fn a_nexus_repository_reads_through_its_protocol() {
        assert_eq!(
            nexus_source_url(
                "https://nexus.example.com/",
                "nuget-hosted",
                None,
                Protocol::NuGet
            ),
            "https://nexus.example.com/repository/nuget-hosted/index.json"
        );
        assert_eq!(
            nexus_source_url(
                "https://nexus.example.com",
                "npm-hosted",
                Some("ignored"),
                Protocol::Npm
            ),
            "https://nexus.example.com/repository/npm-hosted"
        );
        assert_eq!(
            nexus_source_url(
                "https://nexus.example.com",
                "docker-hosted",
                None,
                Protocol::Images
            ),
            "https://nexus.example.com/repository/docker-hosted"
        );
        assert_eq!(
            nexus_source_url(
                "https://nexus.example.com",
                "docker-hosted",
                Some("https://nexus.example.com:8082"),
                Protocol::Images
            ),
            "https://nexus.example.com:8082"
        );
        assert_eq!(Protocol::of("npm", false), Protocol::Npm);
        assert_eq!(Protocol::of("nuget", false), Protocol::NuGet);
        assert_eq!(Protocol::of("docker", true), Protocol::Images);
        assert_eq!(Protocol::of("raw", false), Protocol::Raw);
        assert_eq!(Protocol::of("apt", false), Protocol::Apt);
        assert_eq!(
            nexus_source_url(
                "https://nexus.example.com",
                "apt-hosted",
                None,
                Protocol::Apt
            ),
            "https://nexus.example.com/repository/apt-hosted"
        );
        assert_eq!(
            nexus_source_url(
                "https://nexus.example.com/",
                "raw-hosted",
                None,
                Protocol::Raw
            ),
            "https://nexus.example.com/repository/raw-hosted"
        );
    }

    #[test]
    fn a_new_import_picks_its_listing() {
        assert_eq!(Listing::of(false, false), Listing::Search);
        assert_eq!(Listing::of(true, false), Listing::Catalog);
        assert_eq!(Listing::of(true, true), Listing::Names);
        for listing in [
            Listing::Search,
            Listing::Catalog,
            Listing::All,
            Listing::Assets,
            Listing::Directories,
            Listing::Release,
            Listing::Names,
        ] {
            assert_eq!(Listing::parse(listing.as_str()), listing);
        }
    }

    #[test]
    fn a_listed_file_keeps_what_the_source_says_and_fails_on_a_path_forge_refuses() {
        let sha512 = "ab".repeat(64);
        let created: DateTime<Utc> = "2024-05-06T07:08:09.123Z".parse().unwrap();
        let found = listed_file(raw::Listed {
            path: "docs/a bü.txt".into(),
            size: Some(12),
            content_type: Some("text/plain".into()),
            sha512: Some(sha512.clone()),
            sha256: Some("cd".repeat(32)),
            created: Some(created),
            downloaded: Some(DateTime::UNIX_EPOCH),
            uploader: Some("admin".into()),
            ..raw::Listed::default()
        });
        assert_eq!(found.kind, "file");
        assert_eq!(found.name, "docs/a bü.txt");
        assert_eq!(found.version, "");
        assert_eq!(found.size, Some(12));
        assert_eq!(found.published_at, Some(created));
        // A time at the epoch is none.
        assert_eq!(found.downloaded_at, None);
        assert_eq!(found.uploader.as_deref(), Some("admin"));
        assert_eq!(found.source.error, None);
        // Nexus' hex SHA-512 is kept in base64, as the store keeps it.
        assert_eq!(
            found.source.sha512.as_deref(),
            Some(
                base64::engine::general_purpose::STANDARD
                    .encode(hex::decode(&sha512).unwrap())
                    .as_str()
            )
        );
        let stored = serde_json::to_value(&found.source).unwrap();
        assert_eq!(stored["content_type"], "text/plain");
        assert!(stored.get("missing").is_none() && stored.get("sidecar").is_none());

        for (path, reason) in [
            ("a//b", "empty segment"),
            ("a/../b", "`..` segments"),
            ("a\\b", "backslashes"),
            ("a/b\u{7}c", "control characters"),
            (&format!("a/{}", "x".repeat(256)), "longer than 255 bytes"),
            (&"abc/".repeat(300), "longer than 1024 bytes"),
        ] {
            let found = listed_file(raw::Listed {
                path: path.to_string(),
                ..raw::Listed::default()
            });
            let error = found.source.error.unwrap_or_default();
            assert!(error.starts_with("Forge refuses the path: "), "{error}");
            assert!(error.contains(reason), "{path}: {error}");
        }
    }

    #[test]
    fn an_index_entry_is_an_item_with_its_component_and_digests() {
        let entry = forge_format_apt::import::Entry {
            package: "hello".into(),
            version: "0:2.10-3".into(),
            architecture: "amd64".into(),
            filename: "pool/main/h/hello/hello_2.10-3_amd64.deb".into(),
            size: Some(42),
            sha256: Some("ab".repeat(32)),
            sha512: Some("cd".repeat(64)),
        };
        let found = deb_item("contrib", &entry);
        assert_eq!(found.kind, "component");
        assert_eq!(found.name, "hello:amd64");
        // As Forge stores it: an epoch of 0 dropped.
        assert_eq!(found.version, "2.10-3");
        assert_eq!(found.size, Some(42));
        assert_eq!(found.published_at, None);
        let stored = serde_json::to_value(&found.source).unwrap();
        assert_eq!(
            stored,
            serde_json::json!({
                "sha256": "ab".repeat(32),
                "sha512": base64::engine::general_purpose::STANDARD
                    .encode(hex::decode("cd".repeat(64)).unwrap()),
                "filename": "pool/main/h/hello/hello_2.10-3_amd64.deb",
                "component": "contrib",
            })
        );
        let outside = forge_format_apt::import::Entry {
            filename: "../hello.deb".into(),
            ..entry
        };
        assert!(deb_item("main", &outside)
            .source
            .error
            .is_some_and(|e| e.contains("no path below")));
    }

    #[test]
    fn a_refused_path_is_named_printably() {
        assert_eq!(item_path("a/b c"), "a/b c");
        assert_eq!(item_path("a/b\0c\n"), "a/b\\u{0}c\\n");
        let long = item_path(&"ü".repeat(2000));
        assert!(long.ends_with('…'));
        assert!(long.len() <= files::MAX_PATH_BYTES + 4);
    }

    #[test]
    fn an_item_stored_before_reads_as_no_checksum() {
        let legacy = serde_json::json!({
            "name": "Sample.Lib",
            "version": "1.0.0",
            "assets": [{ "path": "Sample.Lib/1.0.0", "sha512": "abc" }]
        });
        let source: ItemSource = serde_json::from_value(legacy).unwrap();
        assert_eq!(source.sha512, None);
        assert!(source.listed);
    }

    #[test]
    fn an_item_source_stores_only_what_it_has() {
        let nuget = ItemSource {
            sha512: Some("abc".into()),
            ..ItemSource::default()
        };
        assert_eq!(
            serde_json::to_value(&nuget).unwrap(),
            serde_json::json!({"sha512": "abc"})
        );
        let unlisted = ItemSource {
            sha512: Some("abc".into()),
            listed: false,
            ..ItemSource::default()
        };
        let stored = serde_json::to_value(&unlisted).unwrap();
        assert_eq!(
            stored,
            serde_json::json!({"listed": false, "sha512": "abc"})
        );
        let read: ItemSource = serde_json::from_value(stored).unwrap();
        assert!(!read.listed);
        let tag = ItemSource {
            target: Some("1.0.0".into()),
            ..ItemSource::default()
        };
        let stored = serde_json::to_value(&tag).unwrap();
        assert_eq!(stored, serde_json::json!({"target": "1.0.0"}));
        let read: ItemSource = serde_json::from_value(stored).unwrap();
        assert_eq!(read.target.as_deref(), Some("1.0.0"));
    }
}
