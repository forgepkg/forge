//! `forge-format-api`: the contract of a Forge format.
//!
//! A format crate teaches Forge one more package format: its identity rules
//! (ids, versions), how to read a package, and its client protocol. Forge
//! keeps everything else — storage, metadata, authentication and
//! authorization, hosted/group semantics, retention, the streaming of
//! package bytes — so a format is small and never sees a credential, a
//! storage key, or a whole package in memory.
//!
//! A format stores package versions, files under paths (raw), or images
//! (Docker / OCI): its [`Descriptor`] says which (`storage`). A files format
//! has no identity rules and no packages to read: it keeps the defaults of
//! those methods and implements the protocol over the host's file store
//! ([`Query::File`] … [`Query::Remove`], [`Action::ServeFile`]). An images
//! format implements it over the host's image store ([`images`]): it splits
//! request paths ([`FormatSpec::image_path`]), reads manifests
//! ([`FormatSpec::parse_manifest`]) and answers in its own words what the
//! host refused ([`FormatSpec::image_error`]).
//!
//! A format is a crate under `crates/formats/<id>/` implementing
//! [`FormatSpec`], describing itself with a [`Descriptor`], linked into
//! the server and called directly (apt, Docker, NuGet, npm, raw).

pub mod files;
pub mod images;
mod types;

#[cfg(feature = "testing")]
pub mod testing;

use std::cmp::Ordering;
use std::io::{Read, Seek, Write};
use std::path::Path;

pub use types::*;

use images::{ArtifactFiles, ImageError, ImagePath, ParsedManifest};

/// A package the host staged, lent to [`FormatSpec::parse_package`].
pub trait PackageSource: Read + Seek {}

impl<T: Read + Seek + ?Sized> PackageSource for T {}

/// A package format, as Forge calls it.
///
/// Every method is synchronous and may be called from any thread, in any
/// order, any number of times. The host runs the protocol methods
/// ([`Self::handle`], [`Self::render`]) and parsing off its async workers, so
/// they may take as long as they need; the rules ([`Self::canonical_id`]
/// through [`Self::compare_versions`], [`Self::manifest_summary`]) run inline
/// and must be quick.
///
/// A package format implements the rules and [`Self::parse_package`]. A
/// files format has neither ids nor versions nor packages: it keeps their
/// defaults, which refuse every id, version and package.
pub trait FormatSpec: Send + Sync + 'static {
    /// What the format says about itself: its id, name, repository kinds,
    /// storage and asset names. A `'static` value the crate defines next to
    /// its implementation (`pub const DESCRIPTOR`).
    fn descriptor(&self) -> &'static Descriptor;

    /// The format id, the descriptor's.
    fn id(&self) -> &'static str {
        self.descriptor().id
    }

    /// The canonical form of a package id, used for lookups and uniqueness
    /// (e.g. lowercased). The default keeps the id as it is.
    fn canonical_id(&self, id: &str) -> String {
        id.to_string()
    }

    /// Whether `id` (canonical) is a well-formed id. The host treats a query
    /// or an action naming any other id like one naming an unknown package
    /// (an empty answer, a 404). The default accepts none.
    fn validate_id(&self, id: &str) -> Result<(), FormatError> {
        Err(FormatError::InvalidId(format!(
            "{id:?}: this format has no packages"
        )))
    }

    /// The normalized form of a version, used for lookups and uniqueness.
    /// Prerelease versions must contain a `-` (the host filters on it). The
    /// default accepts none.
    fn normalize_version(&self, version: &str) -> Result<String, FormatError> {
        Err(FormatError::InvalidVersion(format!(
            "{version:?}: this format has no versions"
        )))
    }

    /// The order of two normalized versions. The default is byte order.
    fn compare_versions(&self, a: &str, b: &str) -> Ordering {
        a.cmp(b)
    }

    /// Retention: the class of a normalized version (release, prerelease
    /// or snapshot), which a rule's `release_type` filters on and
    /// `prerelease_superseded_for_days` reads. The default is SemVer's rule:
    /// a version with a `-` is a prerelease, any other a release. A format
    /// whose versions say it otherwise (Maven: `33.0.0-jre` is a release,
    /// `1.0-SNAPSHOT` a snapshot) overrides it.
    fn version_class(&self, version: &str) -> VersionClass {
        if version.contains('-') {
            VersionClass::Prerelease
        } else {
            VersionClass::Release
        }
    }

    /// Retention: the partition of a package's versions within which the
    /// keep-N rules count (`keep_last_n`, `keep_n_most_downloaded`,
    /// `max_versions_per_package`), so that a format defines what "the
    /// newest N" means. `None` (the default): the package is one partition,
    /// so its newest N versions are kept. A format returns a key of its own
    /// for versions it counts apart: Maven the base version of a timestamped
    /// snapshot build (the newest N builds of each `-SNAPSHOT` version), apt
    /// the architecture a build is for. `id` is canonical, `version`
    /// normalized; called once per version and rule, so keep it quick.
    fn retention_partition(&self, id: &str, version: &str) -> Option<String> {
        let _ = (id, version);
        None
    }

    /// Read a package's identity, manifest and dependencies. `package` is
    /// positioned at its start. The default reads none.
    fn parse_package(&self, package: &mut dyn PackageSource) -> Result<ParsedPackage, FormatError> {
        let _ = package;
        Err(FormatError::InvalidPackage(
            "this format stores files, not packages".into(),
        ))
    }

    /// [`Self::parse_package`] of a package the host staged at `path`.
    fn parse_package_file(&self, path: &Path) -> Result<ParsedPackage, FormatError> {
        let mut file = std::fs::File::open(path)
            .map_err(|e| FormatError::Internal(format!("open the staged package: {e}")))?;
        self.parse_package(&mut file)
    }

    /// The fields of [`Self::manifest_summary`] of which a hosted repository
    /// holds a bounded number of distinct values ([`SummaryCap`]). The host
    /// refuses (400) a publish or an import of a version whose summary would
    /// add a value past a cap, so whatever the repository's indexes make of
    /// those values stays bounded. The default has none.
    fn summary_caps(&self) -> &'static [SummaryCap] {
        &[]
    }

    /// A JSON object summarizing `manifest`, stored with the version so that
    /// rendering never re-reads the manifest ([`PackageInfo::summary`]).
    /// `None` when there is nothing worth keeping. Every listing hands each
    /// version's summary back, so keep it small. The default keeps none.
    fn manifest_summary(&self, manifest: &[u8]) -> Option<String> {
        let _ = manifest;
        None
    }

    /// The README a manifest carries, shown on the web UI's package page.
    /// Asked only of a format whose descriptor says [`Descriptor::readme`].
    /// `None` by default.
    fn readme(&self, manifest: &[u8]) -> Option<String> {
        let _ = manifest;
        None
    }

    /// A group's reserved prefix as the host stores it, from what an
    /// administrator typed (trimmed, a trailing `*` dropped): refused when it
    /// cannot start a package id. The default takes letters, digits, `.`,
    /// `_` and `-`, lowercased.
    fn reserved_prefix(&self, prefix: &str) -> Result<String, FormatError> {
        let valid = !prefix.is_empty()
            && prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if valid {
            Ok(prefix.to_ascii_lowercase())
        } else {
            Err(FormatError::InvalidId(format!(
                "{prefix:?} is not a package id prefix (letters, digits, '.', '_', '-')"
            )))
        }
    }

    /// An [`Upload::Document`]: read the request `body`, write the package it
    /// carries to `package`, and return the rest of the document — or say
    /// there is no package in it. Runs off the async workers; the host bounds
    /// the package by the repository's upload limit, the format the document.
    fn unpack_upload(
        &self,
        body: &mut dyn Read,
        package: &mut dyn Write,
    ) -> Result<Unpacked, FormatError> {
        let _ = (body, package);
        Err(FormatError::Internal(
            "this format takes no document uploads".into(),
        ))
    }

    /// [`Self::parse_package`] of a package [`Self::unpack_upload`] wrote,
    /// with the document it came in: what the document says about the
    /// package (its digests, its manifest) is checked here. The default
    /// ignores the document.
    fn parse_upload(
        &self,
        upload: &Uploaded<'_>,
        package: &mut dyn PackageSource,
    ) -> Result<ParsedPackage, FormatError> {
        let _ = upload;
        self.parse_package(package)
    }

    /// The changes to make once a document's package is stored as
    /// `package` (npm: the dist-tags the document sets). None by default.
    fn published(&self, document: &[u8], package: &PackageRef) -> Vec<Change> {
        let _ = (document, package);
        Vec::new()
    }

    /// The response to an [`Action::Auth`] that succeeded.
    fn auth_response(&self, repo: &Repository, req: &Request, outcome: &AuthOutcome) -> Response {
        let _ = (repo, req, outcome);
        Response::text(500, "this format has no logins")
    }

    /// The body of an error the host answers with (a refusal, a conflict, a
    /// missing package), for clients that read errors in a shape of their
    /// own: npm prints `{"error": ...}`. The host keeps the status and its
    /// own headers (`WWW-Authenticate`, `Retry-After`) and takes the
    /// content type and the body. `None` (the default): plain text.
    fn error_response(&self, status: u16, message: &str) -> Option<Response> {
        let _ = (status, message);
        None
    }

    /// What a request is: a response right away, data to load first (then
    /// [`Self::render`]), or an action only the host can perform.
    ///
    /// The host has authenticated the caller before it asks, and checks
    /// the answer against what the caller may do (GET/HEAD read, PUT/POST
    /// write, DELETE delete) — loads, downloads, forwards and responses
    /// need read, a publish or a change the permission it is for, a body
    /// what [`BodyUse`] says, and a login nothing.
    fn handle(&self, repo: &Repository, req: &Request) -> Action;

    /// What to do once the data [`Self::handle`] (and earlier rounds of
    /// `render`) asked for is loaded: `data` holds every query so far with
    /// its answer. Anything `handle` may answer: a response, more data to
    /// load, or an action of the host's.
    fn render(&self, repo: &Repository, req: &Request, data: &[Loaded]) -> Action;

    /// The body of an [`Action::Forward`] without the packages `hidden`
    /// names: the reserved prefixes of every group on the way to the proxy,
    /// and the caller's content selectors on every repository on the way,
    /// keep their packages' names from the upstream.
    /// `hidden` takes a package id as the body writes it. `None` when the
    /// body cannot be filtered: the host then refuses the request (400) and
    /// never sends it on unfiltered. The default filters nothing, so a
    /// format with forwards that can be filtered implements it.
    fn forward_body(&self, forward: &Forward, hidden: &dyn Fn(&str) -> bool) -> Option<Vec<u8>> {
        let _ = (forward, hidden);
        None
    }

    /// The upstream side of the format's proxy repositories: what to fetch
    /// from `remote` for `op`, and what came of it. `fetched` holds every
    /// fetch of earlier rounds with its result, so a format stays stateless.
    ///
    /// The host does the rest of what a proxy is: it sends every request
    /// (only to origins the upstream points at, see [`Fetch`]; credentials
    /// only to the upstream's own origin; bounded in size and time, cached
    /// as [`Fetch::freshness`] says), downloads and verifies packages, and
    /// keeps the package delay, the not-found markers and the offline mode.
    /// Only a format whose descriptor lists the `proxy` kind is asked;
    /// the default says so.
    fn upstream(
        &self,
        remote: &Remote,
        op: &UpstreamOp,
        fetched: &[FetchResult],
    ) -> Result<UpstreamStep, FormatError> {
        let _ = (remote, op, fetched);
        Err(FormatError::Internal(
            "this format has no proxy repositories".into(),
        ))
    }

    /// Images formats: split the path of a request below the format's mount
    /// (`/docker-hosted/team/app/manifests/latest`) into the name the
    /// client wrote and the endpoint, with what the request needs. The host
    /// resolves the name and authorizes the request with it before
    /// [`Self::handle`]; an error is answered with [`Self::image_error`].
    /// `query` is the request's raw query string, without its `?`. The
    /// default knows no endpoint.
    fn image_path(&self, method: &str, path: &str, query: &str) -> Result<ImagePath, ImageError> {
        let _ = (method, path, query);
        Err(ImageError::NotAnEndpoint)
    }

    /// The value a repository of `kind` keeps for option `name`
    /// ([`Descriptor::options`]) when an administrator sets it to `value`,
    /// or why it is refused (shown to the administrator). The host has
    /// checked that the format has the option and that `kind` takes it. The
    /// default takes the value trimmed: one line of at most 256 bytes, not
    /// empty.
    fn check_option(
        &self,
        kind: RepositoryKind,
        name: &str,
        value: &str,
    ) -> Result<String, FormatError> {
        let _ = (kind, name);
        let value = value.trim();
        if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
            return Err(FormatError::InvalidId(
                "an option is one line of at most 256 bytes".into(),
            ));
        }
        Ok(value.to_string())
    }

    /// Formats with [`Descriptor::indexes`]: the files of a repository's
    /// indexes, made of its packages ([`IndexInput`]). The host calls it
    /// when a client asks for an index ([`Query::Index`]) and the
    /// repository's packages, options or signing keys changed since the
    /// last one; it signs the copies each file names
    /// ([`IndexFile::signed`]) with every signing key of the repository,
    /// and replaces the previous index with all the files at once. Must be
    /// deterministic but for [`IndexInput::generated`]. The default makes
    /// none.
    ///
    /// Each file goes to `sink` as soon as it is made, which stores it, so
    /// that a format holds one file (an apt list and its copies) at a time,
    /// not the whole index (#797). An error from `sink` (the index grew
    /// past what the host stores) is returned as it is. A format checks
    /// what its files will hold against [`IndexInput::max_bytes`] before it
    /// makes any.
    fn index(
        &self,
        repo: &Repository,
        input: &IndexInput,
        sink: &mut dyn FnMut(IndexFile) -> Result<(), FormatError>,
    ) -> Result<(), FormatError> {
        let _ = (repo, input, sink);
        Err(FormatError::Internal("this format keeps no indexes".into()))
    }

    /// A package format: the package the file the host keeps at `path`
    /// belongs to, which package selectors decide on: a proxy's copy of a
    /// package names it ([`FilePackage::Package`], its canonical id); a
    /// file of no package (an index) is every reader's
    /// ([`FilePackage::None`]); a package's file whose package the path does
    /// not name is only a reader's whom every package is visible to
    /// ([`FilePackage::Unknown`]). The default: none.
    fn file_package(&self, path: &str) -> FilePackage {
        let _ = path;
        FilePackage::None
    }

    /// Proxies that keep the upstream's files: the paths of the files that
    /// are published together with the file at `path` and list it, the one
    /// clients read first first (an apt distribution's `InRelease`, then
    /// `Release`), never `path` itself. The host serves the cached file
    /// consistent with them: it re-validates the file once one of them was
    /// replaced after the file was last checked, and when the first of them
    /// it holds lists the file with another size or digest
    /// ([`Self::file_listed`]). The default: none, every file is re-validated
    /// on its own clock.
    fn file_releases(&self, path: &str) -> Vec<String> {
        let _ = path;
        Vec::new()
    }

    /// The size and SHA-256 that `release`, the content of the file at
    /// `release_path` (one of [`Self::file_releases`] of `path`), lists for
    /// the file at `path`; `None` when it does not list it, or cannot be
    /// read. The default: none.
    fn file_listed(&self, release_path: &str, release: &[u8], path: &str) -> Option<ListedFile> {
        let _ = (release_path, release, path);
        None
    }

    /// Images formats: the response to a request the host refused, or to
    /// what failed while it served it outside a query ([`ImageError`]).
    /// The host adds its own headers (a Bearer challenge). The default is
    /// a plain-text error.
    fn image_error(&self, error: &ImageError) -> Response {
        Response::text(500, &format!("{error:?}"))
    }

    /// Images formats: what a manifest names and says. `content_type` is
    /// the one it was pushed or fetched with, if any. The host stages a
    /// pushed manifest (at most [`images::MAX_MANIFEST_BYTES`]) and checks
    /// what it names before it commits it; a proxy's manifests are read the
    /// same way. The default reads none.
    fn parse_manifest(
        &self,
        manifest: &[u8],
        content_type: Option<&str>,
    ) -> Result<ParsedManifest, FormatError> {
        let _ = (manifest, content_type);
        Err(FormatError::MalformedManifest(
            "this format stores no images".into(),
        ))
    }

    /// Images formats: the part of a manifest's summary its config blob
    /// ([`ParsedManifest::config`], of `media_type`) holds, as a JSON object
    /// the host merges into the summary (an image's platform, a chart's
    /// metadata). The default has none.
    fn config_summary(&self, media_type: &str, config: &[u8]) -> Option<String> {
        let _ = (media_type, config);
        None
    }

    /// Images formats: the files the web UI shows of an artifact, read
    /// from the blob [`ParsedManifest::files`] names, which the host lends
    /// positioned at its start. The default reads none.
    fn artifact_files(&self, blob: &mut dyn PackageSource) -> ArtifactFiles {
        let _ = blob;
        ArtifactFiles::default()
    }
}
