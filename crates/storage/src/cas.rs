//! Content-addressed storage (CAS) ingest.
//!
//! [`Cas::stage`] streams an arbitrary reader to a temp file while hashing it
//! without mutating the database or S3. [`Cas::commit`] then registers an ingest
//! lease and uploads the object **only if absent**. The lease fences deferred
//! deletion until the caller atomically consumes it with
//! `blob_dao::commit_ingest_and_incref` in the transaction that attaches the
//! component/asset reference.
//!
//! The returned [`StoredBlob`] keeps the temp file alive ([`tempfile::TempPath`])
//! so the caller can hand it to a format parser before dropping it.
//!
//! [`Cas::stage_sized`] stages a body whose size is known before it arrives
//! (a download's `Content-Length`) a chunk at a time, for readers that follow
//! the staged file while it is written ([`StageReader`]): a docker proxy
//! serves a layer to its clients as it downloads it.
//!
//! ## Temp space
//!
//! Staged files live in one directory ([`Staging`]) and count against an
//! optional byte budget shared by every upload and download of the process:
//! bytes are reserved as they arrive (a sized stage's all at once, when it
//! starts) and released when the temp file and its readers are dropped, and
//! a stage that would exceed the budget fails with
//! [`CasError::StagingFull`] instead of filling the disk (a burst of
//! first-time proxy downloads of large packages would otherwise get the pod
//! evicted). Each process stages in a subdirectory of its own, locked while
//! the process lives, so [`Staging::sweep_stale`] removes what a killed
//! process left there at startup, however recent, instead of letting it take
//! up space beside the new process's budget.
//!
//! The staging directory must belong to the process's user and must not be
//! writable by others (unless sticky, like `/tmp`), and Forge creates it and
//! its process subdirectories with mode `0700`: whoever owns the directory can
//! swap the files in it. A staged file is read back (to parse it, to upload
//! it) through the handle staging wrote it with ([`StagedBlob::read_path`]),
//! never by its name, so what is parsed and uploaded is the file that was
//! hashed.

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use sqlx::PgPool;
use tempfile::TempPath;
use tokio::io::{copy, AsyncRead, ReadBuf};
use tokio::sync::Semaphore;

use crate::hash::HashingWriter;
use crate::s3::{BlobStore, S3Error};

/// An ingest lease comfortably covers S3 promotion plus package transaction
/// work. Abandoned leases are ignored after this bound and pruned by the
/// reconciler; successful commits consume them immediately.
const INGEST_LEASE: chrono::Duration = chrono::Duration::hours(1);

/// Renew far ahead of expiry. The heartbeat runs independently of an
/// arbitrarily slow S3 request and remains alive with `StoredBlob` through the
/// caller's database transaction.
const INGEST_HEARTBEAT: std::time::Duration = std::time::Duration::from_secs(20);

/// A crashed delete owner may be fenced out after this interval. S3 deletion
/// is idempotent, and the DB token prevents the stale owner from finalizing a
/// reservation it no longer owns.
pub(crate) const DELETE_RESERVATION_LEASE: chrono::Duration = chrono::Duration::seconds(60);

/// Poll interval while a healthy peer is completing an S3 delete.
const DELETION_WAIT: std::time::Duration = std::time::Duration::from_millis(25);

/// Errors raised while ingesting content into the CAS.
#[derive(Debug, thiserror::Error)]
pub enum CasError {
    #[error("content exceeds max_bytes limit of {limit} bytes")]
    TooLarge { limit: u64 },
    /// Staging this content would exceed the process-wide temp-space budget
    /// (`limit` bytes); the caller should answer "try again later".
    #[error("temporary staging space is exhausted ({limit} bytes in use)")]
    StagingFull { limit: u64 },
    #[error("content size {size} bytes exceeds i64::MAX and cannot be stored")]
    SizeOverflow { size: u64 },
    /// A body of known size ([`Cas::stage_sized`]) brought more or fewer
    /// bytes than it declared.
    #[error("the content is not the {declared} bytes it declared")]
    SizeMismatch { declared: u64 },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("s3 error: {0}")]
    S3(#[from] S3Error),
    #[error("database error: {0}")]
    Db(#[source] sqlx::Error),
}

impl From<sqlx::Error> for CasError {
    fn from(e: sqlx::Error) -> Self {
        forge_db::observe_error(&e);
        CasError::Db(e)
    }
}

impl CasError {
    /// Whether S3 could not be reached (see [`S3Error::Unavailable`]): the
    /// caller should answer "try again later". That includes staging a
    /// stream read from S3 whose read failed so (the [`S3Error`] inside the
    /// I/O error).
    pub fn is_unavailable(&self) -> bool {
        match self {
            CasError::S3(e) => e.is_unavailable(),
            CasError::Io(e) => e
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<S3Error>())
                .is_some_and(S3Error::is_unavailable),
            _ => false,
        }
    }
}

/// Locally staged bytes and their content hashes.
///
/// Staging is intentionally mutation-free so a format parser and authorization
/// policy can inspect package identity before any database/S3 side effect.
#[derive(Debug)]
pub struct StagedBlob {
    pub sha256: String,
    pub sha512_base64: String,
    pub size: u64,
    pub temp_path: TempPath,
    /// The handle the bytes were written and hashed through.
    file: std::fs::File,
    /// The temp-space reservation, released with the temp file (and the
    /// readers of a [`SizedStage`]).
    reservation: Option<Arc<Reservation>>,
    /// Keeps the process's staging subdirectory (and its lock) alive while
    /// the temp file is in it.
    own_dir: Option<Arc<OwnDir>>,
}

/// Result of ingesting content: its content address, integrity hash, size, and
/// the live temp file holding the bytes.
#[derive(Debug)]
pub struct StoredBlob {
    /// Lowercase hex SHA-256 — the blob primary key and S3 key material.
    pub sha256: String,
    /// Standard base64 SHA-512 — for asset integrity / NuGet hash fields.
    pub sha512_base64: String,
    /// Total byte count.
    pub size: u64,
    /// The temp file holding the content. Kept alive so callers can re-read it
    /// (e.g. parse the package) before it is dropped/unlinked.
    pub temp_path: TempPath,
    /// The handle the bytes were written and hashed through.
    file: std::fs::File,
    /// The S3 key the object was stored under.
    pub s3_key: String,
    /// Whether this ingest performed a fresh S3 upload (`false` = dedup hit).
    pub uploaded: bool,
    /// Lease consumed atomically with the reference-count increment.
    pub ingest_token: uuid::Uuid,
    _lease_guard: IngestLeaseGuard,
    /// The temp-space reservation, released with the temp file (and the
    /// readers of a [`SizedStage`]).
    _reservation: Option<Arc<Reservation>>,
    /// Keeps the staging subdirectory alive while the temp file is in it.
    _own_dir: Option<Arc<OwnDir>>,
}

/// Bytes reserved from a staging budget, given back when dropped. Counted in
/// `u64` itself: a tokio permit keeps its count in a `u32`, which one staged
/// file of 4 GiB or more would overflow.
#[derive(Debug)]
struct Reservation {
    budget: Arc<Semaphore>,
    bytes: u64,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.budget
            .add_permits(usize::try_from(self.bytes).unwrap_or(usize::MAX));
    }
}

#[derive(Debug)]
struct IngestLeaseGuard {
    token: uuid::Uuid,
    pool: PgPool,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

impl IngestLeaseGuard {
    fn start(pool: PgPool, token: uuid::Uuid) -> Self {
        let (stop, mut stopped) = tokio::sync::oneshot::channel();
        let heartbeat_pool = pool.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(INGEST_HEARTBEAT);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    _ = ticker.tick() => {
                        // The lease end is compared with the database's clock.
                        let renewed = match forge_db::db_now(&heartbeat_pool).await {
                            Ok(now) => forge_db::blob_dao::refresh_ingest(
                                &heartbeat_pool,
                                token,
                                now + INGEST_LEASE,
                            ).await,
                            Err(error) => Err(error),
                        };
                        match renewed {
                            Ok(true) => {}
                            Ok(false) => break,
                            Err(error) => tracing::warn!(
                                ingest_token = %token,
                                error = %error,
                                "failed to renew blob ingest lease"
                            ),
                        }
                    }
                }
            }
        });
        Self {
            token,
            pool,
            stop: Some(stop),
        }
    }
}

impl Drop for IngestLeaseGuard {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        // Successful reference transactions already consumed the token. On
        // every rollback/early-return path this best-effort cleanup removes the
        // deletion fence immediately instead of waiting for lease expiry.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let pool = self.pool.clone();
            let token = self.token;
            runtime.spawn(async move {
                if let Err(error) = forge_db::blob_dao::abort_ingest(&pool, token).await {
                    tracing::warn!(
                        ingest_token = %token,
                        error = %error,
                        "failed to release dropped blob ingest lease"
                    );
                }
            });
        }
    }
}

/// Where staged bytes are written and how many may be staged at once.
#[derive(Clone, Debug)]
pub struct Staging {
    /// The staging directory, possibly shared with other processes.
    dir: PathBuf,
    /// This process's own subdirectory of `dir`, where it stages (`None` only
    /// for the fallback of [`Staging::default`], which stages in `dir`).
    /// Shared by every clone, so a replacement ([`Staging::own_dir`]) is
    /// seen by all of them.
    own: Option<Arc<Mutex<Arc<OwnDir>>>>,
    /// One permit per byte; `None` = no budget.
    budget: Option<Arc<Semaphore>>,
    limit: u64,
}

/// A process's own staging subdirectory, removed with the last handle to it.
/// Its lock file stays locked (`flock`) while the directory is in use, and
/// the kernel releases the lock when the process dies: that is how
/// [`Staging::sweep_stale`] tells a live process's directory, however old,
/// from one a killed process left, however recent. On a file system without
/// working locks there is no lock (`None`); sweeps then go by idle time.
#[derive(Debug)]
struct OwnDir {
    path: PathBuf,
    lock: Option<std::fs::File>,
}

impl OwnDir {
    /// Create and lock a new subdirectory of `dir`. It is locked under a
    /// hidden name and only then renamed to one a sweep looks at, so no sweep
    /// ever finds it unlocked.
    fn create(dir: &Path) -> std::io::Result<Arc<Self>> {
        let name = format!(
            "{}{}",
            Staging::OWN_DIR_PREFIX,
            uuid::Uuid::new_v4().simple()
        );
        let pending = dir.join(format!(".{name}"));
        let path = dir.join(name);
        create_private_dir(&pending, false)?;
        let locked = (|| {
            let lock = std::fs::File::create(pending.join(Staging::LOCK_FILE))?;
            let lock = match lock.try_lock() {
                Ok(()) => Some(lock),
                // A file system without working locks (`flock` unsupported,
                // NFS without lockd): stage anyway. Sweeps cannot try this
                // lock either, so they remove only files idle past their
                // threshold here, never a stage in flight.
                Err(std::fs::TryLockError::Error(error)) => {
                    tracing::warn!(
                        %error,
                        dir = %dir.display(),
                        "the staging directory does not support file locks; staging without one"
                    );
                    None
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
                }
            };
            std::fs::rename(&pending, &path)?;
            Ok(lock)
        })();
        match locked {
            Ok(lock) => Ok(Arc::new(OwnDir { path, lock })),
            Err(e) => {
                let _ = std::fs::remove_dir_all(&pending);
                Err(e)
            }
        }
    }
}

impl Drop for OwnDir {
    fn drop(&mut self) {
        // Close the lock first: on NFS an open file that is unlinked is
        // renamed to `.nfsXXXX` instead, and the directory could not go.
        drop(self.lock.take());
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

impl StagedBlob {
    /// A path that opens the staged bytes' own file: on Linux
    /// `/proc/self/fd/<n>` of the handle they were written and hashed
    /// through, so whatever replaces the file or its directory in between
    /// cannot change what is parsed or uploaded; elsewhere (or without
    /// `/proc`) the temp file's path in the private staging directory.
    pub fn read_path(&self) -> PathBuf {
        handle_path(&self.file, &self.temp_path)
    }
}

impl StoredBlob {
    /// Like [`StagedBlob::read_path`].
    pub fn read_path(&self) -> PathBuf {
        handle_path(&self.file, &self.temp_path)
    }
}

/// [`StagedBlob::read_path`] of `file`, whose name is `fallback`.
fn handle_path(file: &std::fs::File, fallback: &Path) -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
        if path.exists() {
            return path;
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = file;
    fallback.to_path_buf()
}

/// A stage of a body whose size is known before it arrives, written a chunk
/// at a time ([`Self::write`]) while readers follow it ([`Self::reader`]).
/// Its temp space is reserved whole when it starts ([`Cas::stage_sized`]).
pub struct SizedStage {
    temp: tempfile::NamedTempFile,
    /// Through a handle of the file `tempfile` created, never reopened by
    /// its name. `None` while a write has it, and after one that failed or
    /// was cancelled: the stage is of no use then.
    writer: Option<HashingWriter<std::fs::File>>,
    size: u64,
    written: u64,
    reader: StageReader,
    reservation: Option<Arc<Reservation>>,
    own_dir: Option<Arc<OwnDir>>,
}

/// A read-only handle on a [`SizedStage`]'s file, for reading the bytes it
/// has written ([`SizedStage::written`]) while it writes more. Readers
/// sharing it read at offsets of their own ([`Self::read_at`]). The file
/// stays readable, and its temp space reserved, until the stage, the
/// [`StagedBlob`] or [`StoredBlob`] it became, and every reader are gone.
#[derive(Clone, Debug)]
pub struct StageReader {
    file: Arc<std::fs::File>,
    _reservation: Option<Arc<Reservation>>,
}

impl SizedStage {
    /// The bytes written so far: a [`StageReader`] reads all of them.
    pub fn written(&self) -> u64 {
        self.written
    }

    /// A handle for reading the staged file.
    pub fn reader(&self) -> StageReader {
        self.reader.clone()
    }

    /// Append `chunk` to the staged file and its hashes. Once this returns,
    /// readers read it. More bytes than the body declared fail with
    /// [`CasError::SizeMismatch`].
    ///
    /// Hashed and written on a blocking thread: the bytes of a fast upstream
    /// are always there, and hashing them on the runtime's worker would keep
    /// the readers' responses waiting for it, chunk after chunk (#915).
    pub async fn write(&mut self, chunk: bytes::Bytes) -> Result<(), CasError> {
        let len = chunk.len() as u64;
        if len > self.size - self.written {
            return Err(CasError::SizeMismatch {
                declared: self.size,
            });
        }
        let mut writer = self.writer.take().ok_or_else(Self::broken)?;
        let writer = tokio::task::spawn_blocking(move || {
            std::io::Write::write_all(&mut writer, &chunk).map(|()| writer)
        })
        .await
        .map_err(std::io::Error::other)??;
        self.writer = Some(writer);
        self.written += len;
        Ok(())
    }

    /// The staged blob, once all the declared bytes are written; fewer fail
    /// with [`CasError::SizeMismatch`].
    pub async fn finish(self) -> Result<StagedBlob, CasError> {
        if self.written != self.size {
            return Err(CasError::SizeMismatch {
                declared: self.size,
            });
        }
        let writer = self.writer.ok_or_else(Self::broken)?;
        let (sha256, sha512_base64, size) = writer.digests();
        let (file, temp_path) = self.temp.into_parts();
        Ok(StagedBlob {
            sha256,
            sha512_base64,
            size,
            temp_path,
            file,
            reservation: self.reservation,
            own_dir: self.own_dir,
        })
    }

    /// An earlier write failed or was cancelled part-way.
    fn broken() -> std::io::Error {
        std::io::Error::other("an earlier write to the staged file did not complete")
    }
}

impl StageReader {
    /// Up to `len` bytes of the staged file at `offset`, fewer at its end.
    pub async fn read_at(&self, offset: u64, len: usize) -> std::io::Result<bytes::Bytes> {
        let file = Arc::clone(&self.file);
        tokio::task::spawn_blocking(move || {
            let mut buf = vec![0; len];
            let mut filled = 0;
            while filled < len {
                match read_at(&file, &mut buf[filled..], offset + filled as u64) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            buf.truncate(filled);
            Ok(bytes::Bytes::from(buf))
        })
        .await
        .map_err(std::io::Error::other)?
    }
}

/// A positional read: it moves no file offset, so the stage's writer and
/// the readers of one handle never disturb each other.
#[cfg(unix)]
fn read_at(file: &std::fs::File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(file, buf, offset)
}

/// Moves the handle's file pointer, which is why a reader's handle on
/// Windows is one of its own ([`Cas::stage_sized`]).
#[cfg(windows)]
fn read_at(file: &std::fs::File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(file, buf, offset)
}

/// Create `dir` (and, with `parents`, its missing parents) with mode `0700`.
pub(crate) fn create_private_dir(dir: &Path, parents: bool) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(parents);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// Refuse a staging directory another local user could tamper with: one that
/// is not this process's user's, or that group or others can write to
/// without the sticky bit (which keeps them from renaming what is not
/// theirs). Whoever can rename the process's subdirectory can swap a staged
/// package between its hashing and its upload, and through content-addressed
/// dedup that would poison every repository holding the package.
fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    ensure_owned_dir(dir, "staging directory", "server.staging_dir", true)
}

/// Refuse `dir` (the `what` that `setting` names) unless it is this
/// process's user's and neither group nor others can write to it; with
/// `sticky_ok`, a sticky directory others can write (like `/tmp`) passes.
pub(crate) fn ensure_owned_dir(
    dir: &Path,
    what: &str,
    setting: &str,
    sticky_ok: bool,
) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let refuse = |why: String| {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "{what} {} {why}; use a directory only Forge's user can write ({setting})",
                    dir.display()
                ),
            ))
        };
        let meta = std::fs::metadata(dir)?;
        if !meta.is_dir() {
            return refuse("is not a directory".into());
        }
        let euid = rustix::process::geteuid().as_raw();
        if meta.uid() != euid {
            return refuse(format!(
                "belongs to uid {}, not to this process's user (uid {euid})",
                meta.uid()
            ));
        }
        let mode = meta.permissions().mode();
        if mode & 0o022 != 0 && !(sticky_ok && mode & 0o1000 != 0) {
            return refuse(format!(
                "is writable by group or others (mode {:o})",
                mode & 0o7777
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = (dir, what, setting, sticky_ok);
    Ok(())
}

impl Staging {
    /// File-name prefix of staged files.
    const PREFIX: &'static str = "forge-staging-";

    /// Name prefix of a process's own subdirectory ([`OwnDir`]).
    const OWN_DIR_PREFIX: &'static str = "forge-staging-proc-";

    /// The lock file in such a subdirectory.
    const LOCK_FILE: &'static str = ".lock";

    /// The default staging directory: `forge-staging` under the system temp
    /// directory.
    pub fn default_dir() -> PathBuf {
        std::env::temp_dir().join("forge-staging")
    }

    /// Stage under `dir` (created if missing), in a new subdirectory of this
    /// process's own, with at most `max_bytes` in use at once (`None`: no
    /// budget).
    ///
    /// The directory must belong to this process's user and must not be
    /// writable by group or others unless it is sticky
    /// ([`ensure_private_dir`]); it is created with mode `0700` and resolved
    /// once, so a symbolic link to it cannot be repointed later.
    pub fn new(dir: impl Into<PathBuf>, max_bytes: Option<u64>) -> std::io::Result<Self> {
        let dir = dir.into();
        create_private_dir(&dir, true)?;
        let dir = std::fs::canonicalize(&dir)?;
        ensure_private_dir(&dir)?;
        let own = Some(Arc::new(Mutex::new(OwnDir::create(&dir)?)));
        let limit = max_bytes.unwrap_or(0);
        let budget = max_bytes.map(|bytes| {
            let permits = usize::try_from(bytes)
                .unwrap_or(usize::MAX)
                .min(Semaphore::MAX_PERMITS);
            Arc::new(Semaphore::new(permits))
        });
        Ok(Staging {
            dir,
            own,
            budget,
            limit,
        })
    }

    /// The staging directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The bytes staged now and the budget they count against, `None`
    /// without a budget (nothing counts them then).
    pub fn usage(&self) -> Option<(u64, u64)> {
        let budget = self.budget.as_ref()?;
        let permits = usize::try_from(self.limit)
            .unwrap_or(usize::MAX)
            .min(Semaphore::MAX_PERMITS);
        let in_use = permits.saturating_sub(budget.available_permits());
        Some((in_use as u64, self.limit))
    }

    /// This process's own subdirectory, and the handle that keeps it alive
    /// while a staged file is in it (`None`: stage in `dir` itself). One that
    /// has disappeared is replaced by a new one: a sweep on another host,
    /// whose locks this host's do not reach, can remove it while this process
    /// lives, and only the stages in flight then should fail.
    fn own_dir(&self) -> std::io::Result<Option<Arc<OwnDir>>> {
        let Some(own) = &self.own else {
            return Ok(None);
        };
        let mut current = own.lock().unwrap_or_else(PoisonError::into_inner);
        if !current.path.is_dir() {
            tracing::warn!(
                dir = %current.path.display(),
                "staging subdirectory disappeared; staging in a new one"
            );
            std::fs::create_dir_all(&self.dir)?;
            *current = OwnDir::create(&self.dir)?;
        }
        Ok(Some(Arc::clone(&current)))
    }

    /// Remove what killed processes left in the staging directory. Returns
    /// how many staged files were removed. Run it at startup, before the
    /// process makes another [`Staging`] in the same directory: on NFS,
    /// whose locks are per process, the sweep could take that one's lock.
    ///
    /// - A process subdirectory goes whenever its lock is free, whatever its
    ///   age: a live process (this one, or another instance sharing the
    ///   directory) holds its lock until it exits. If the lock cannot be
    ///   tried at all (a file system without working locks), only its staged
    ///   files idle for `older_than` go, by the rule below.
    /// - Loose staged files (from versions that staged in the directory
    ///   itself) go once not modified for `older_than`: a running stage writes
    ///   its file continuously and holds it for seconds after, so a long-idle
    ///   one is orphaned. So do subdirectories whose creation was cut short.
    pub fn sweep_stale(&self, older_than: std::time::Duration) -> std::io::Result<usize> {
        let now = std::time::SystemTime::now();
        let idle = |meta: &std::fs::Metadata| {
            meta.modified()
                .ok()
                .and_then(|modified| now.duration_since(modified).ok())
                .unwrap_or_default()
        };
        let is_staged = |name: &str| name.starts_with(Self::PREFIX);
        let remove_if_idle = |path: &Path, name: &str, meta: &std::fs::Metadata| {
            meta.is_file()
                && is_staged(name)
                && idle(meta) >= older_than
                && std::fs::remove_file(path).is_ok()
        };
        // Never this staging's own subdirectory: on NFS its lock, an `fcntl`
        // lock, does not stop this same process from taking it again.
        let own = self.own.as_ref().map(|own| {
            own.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .path
                .clone()
        });
        let mut removed = 0;
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let Ok(meta) = entry.metadata() else { continue };
            let path = entry.path();
            if own.as_ref() == Some(&path) {
                continue;
            }
            if meta.is_dir() && name.starts_with(Self::OWN_DIR_PREFIX) {
                // Taking the lock proves its process gone; held until removed.
                // Opened for writing: NFS emulates `flock` with `fcntl` locks,
                // and an exclusive one needs a writable file.
                let lock = std::fs::File::options()
                    .read(true)
                    .write(true)
                    .open(path.join(Self::LOCK_FILE))
                    .map_err(std::fs::TryLockError::Error)
                    .and_then(|lock| lock.try_lock().map(|()| lock));
                match lock {
                    Ok(lock) => {
                        let staged = std::fs::read_dir(&path).map_or(0, |entries| {
                            entries
                                .filter_map(Result::ok)
                                .filter(|entry| is_staged(&entry.file_name().to_string_lossy()))
                                .count()
                        });
                        // Closed before the removal, as in `OwnDir::drop`.
                        drop(lock);
                        if std::fs::remove_dir_all(&path).is_ok() {
                            removed += staged;
                        }
                    }
                    Err(std::fs::TryLockError::WouldBlock) => {}
                    // No lock file: a directory is locked under a hidden name
                    // before it gets this one, so it was left by a process
                    // that removed its lock on exit but not the directory
                    // (NFS renames an open file on unlink). Gone once idle.
                    Err(std::fs::TryLockError::Error(error))
                        if error.kind() == std::io::ErrorKind::NotFound =>
                    {
                        if idle(&meta) >= older_than {
                            let _ = std::fs::remove_dir_all(&path);
                        }
                    }
                    Err(std::fs::TryLockError::Error(error)) => {
                        tracing::warn!(
                            %error,
                            dir = %path.display(),
                            "cannot try a staging subdirectory's lock; removing only its idle staged files"
                        );
                        for entry in std::fs::read_dir(&path).into_iter().flatten().flatten() {
                            if let Ok(meta) = entry.metadata() {
                                let name = entry.file_name();
                                removed += usize::from(remove_if_idle(
                                    &entry.path(),
                                    &name.to_string_lossy(),
                                    &meta,
                                ));
                            }
                        }
                    }
                }
            } else if meta.is_dir()
                && name
                    .strip_prefix('.')
                    .is_some_and(|name| name.starts_with(Self::OWN_DIR_PREFIX))
                && idle(&meta) >= older_than
            {
                let _ = std::fs::remove_dir_all(&path);
            } else if remove_if_idle(&path, &name, &meta) {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

impl Default for Staging {
    /// [`Self::default_dir`] without a budget. Falls back to the system temp
    /// directory itself if the subdirectory cannot be created.
    fn default() -> Self {
        Staging::new(Self::default_dir(), None).unwrap_or_else(|_| Staging {
            dir: std::env::temp_dir(),
            own: None,
            budget: None,
            limit: 0,
        })
    }
}

/// Content-addressed store coordinating the S3 object store and the blob table.
#[derive(Clone)]
pub struct Cas {
    store: BlobStore,
    pool: PgPool,
    staging: Staging,
}

impl Cas {
    pub fn new(store: BlobStore, pool: PgPool) -> Self {
        Self {
            store,
            pool,
            staging: Staging::default(),
        }
    }

    /// Stage into `staging` (directory and temp-space budget) instead of the
    /// unbounded default.
    pub fn with_staging(mut self, staging: Staging) -> Self {
        self.staging = staging;
        self
    }

    /// Where this store stages.
    pub fn staging(&self) -> &Staging {
        &self.staging
    }

    /// Compute the stable prefix for a content hash:
    /// `blobs/sha256/{aa}/{bb}/{hash}`.
    ///
    /// New CAS rows append an incarnation UUID to this prefix. Existing rows
    /// keep their stored key. The suffix prevents a delayed DELETE for a
    /// garbage-collected incarnation from deleting a newly revived object.
    pub fn blob_key(sha256: &str) -> String {
        // sha256 hex is 64 chars; aa/bb are the first two byte-pairs.
        let aa = &sha256[0..2];
        let bb = &sha256[2..4];
        format!("blobs/sha256/{aa}/{bb}/{sha256}")
    }

    /// Stage `reader` into a local temp file without DB or S3 mutation.
    ///
    /// 1. Copy bytes into a temp file via [`HashingWriter`], enforcing
    ///    `max_bytes`.
    ///
    /// The temp file is cleaned up automatically on every error path (RAII via
    /// [`TempPath`]).
    pub async fn stage<R>(&self, reader: R, max_bytes: u64) -> Result<StagedBlob, CasError>
    where
        R: AsyncRead + Unpin,
    {
        // Hold a NamedTempFile; convert to TempPath only on success. Until then,
        // dropping it (on any early return) unlinks the file.
        let own_dir = self.staging.own_dir()?;
        let temp = tempfile::Builder::new()
            .prefix(Staging::PREFIX)
            .tempfile_in(own_dir.as_ref().map_or(&self.staging.dir, |own| &own.path))?;

        // Cap the body while streaming so we never buffer an oversized
        // payload to disk in full, and reserve temp space as it arrives.
        let mut reader = BudgetedReader {
            inner: LimitedReader::new(reader, max_bytes),
            budget: self.staging.budget.clone(),
            reservation: None,
            exhausted: false,
        };
        let (sha256, sha512_base64, size) = {
            // Through the file `tempfile` created (`O_EXCL`), never reopened
            // by its name.
            let file = tokio::fs::File::from_std(temp.as_file().try_clone()?);
            let mut writer = HashingWriter::new(file);
            match copy(&mut reader, &mut writer).await {
                Ok(_) => {}
                // The copy failed because we tripped a limit; surface a typed
                // error rather than the synthetic io error.
                Err(_) if reader.inner.exceeded => {
                    return Err(CasError::TooLarge { limit: max_bytes });
                }
                Err(_) if reader.exhausted => {
                    tracing::warn!(
                        limit = self.staging.limit,
                        dir = %self.staging.dir.display(),
                        "staging budget exhausted; refusing this upload or download for now"
                    );
                    return Err(CasError::StagingFull {
                        limit: self.staging.limit,
                    });
                }
                Err(e) => return Err(CasError::Io(e)),
            }
            // `finalize` flushes the inner file and returns the digests + size.
            writer.finalize().await?
        };

        let (file, temp_path) = temp.into_parts();
        Ok(StagedBlob {
            sha256,
            sha512_base64,
            size,
            temp_path,
            file,
            reservation: reader.reservation.map(Arc::new),
            own_dir,
        })
    }

    /// Start staging a body of exactly `size` bytes (a download's
    /// `Content-Length`), written a chunk at a time while [`StageReader`]s
    /// follow it. All of `size` is reserved from the temp-space budget at
    /// once: a body that would exceed it fails here, with
    /// [`CasError::StagingFull`], before any of it is read. The caller
    /// enforces its own size limit before.
    pub fn stage_sized(&self, size: u64) -> Result<SizedStage, CasError> {
        let reservation = match &self.staging.budget {
            None => None,
            Some(budget) => {
                let mut reservation = Reservation {
                    budget: budget.clone(),
                    bytes: 0,
                };
                // In pieces a tokio permit counts (`u32`); what was taken
                // goes back with `reservation` when a piece does not fit.
                while reservation.bytes < size {
                    let permits = u32::try_from(size - reservation.bytes).unwrap_or(u32::MAX);
                    let Ok(permit) = budget.try_acquire_many(permits) else {
                        tracing::warn!(
                            limit = self.staging.limit,
                            size,
                            dir = %self.staging.dir.display(),
                            "staging budget exhausted; refusing this download for now"
                        );
                        return Err(CasError::StagingFull {
                            limit: self.staging.limit,
                        });
                    };
                    permit.forget();
                    reservation.bytes += u64::from(permits);
                }
                Some(Arc::new(reservation))
            }
        };
        let own_dir = self.staging.own_dir()?;
        let temp = tempfile::Builder::new()
            .prefix(Staging::PREFIX)
            .tempfile_in(own_dir.as_ref().map_or(&self.staging.dir, |own| &own.path))?;
        let writer = Some(HashingWriter::new(temp.as_file().try_clone()?));
        // On Windows a positional read moves the handle's file pointer, so
        // readers get a handle of their own rather than the writer's.
        #[cfg(unix)]
        let file = temp.as_file().try_clone()?;
        #[cfg(not(unix))]
        let file = std::fs::File::open(temp.path())?;
        let reader = StageReader {
            file: Arc::new(file),
            _reservation: reservation.clone(),
        };
        Ok(SizedStage {
            temp,
            writer,
            size,
            written: 0,
            reader,
            reservation,
            own_dir,
        })
    }

    /// Promote locally staged bytes into the CAS and register an ingest lease.
    ///
    /// Lease registration happens before S3 HEAD/PUT. A delete reservation and
    /// an ingest lease both lock the same blob row, so a deletion can neither
    /// start after this method observes the old object nor run before the
    /// caller consumes `ingest_token` in its reference transaction.
    ///
    /// The staged file is written through to the local blob cache.
    pub async fn commit(&self, staged: StagedBlob) -> Result<StoredBlob, CasError> {
        self.promote(staged, true).await
    }

    /// [`Self::commit`] without the write-through to the local blob cache,
    /// for bytes nobody downloads as they are: the chunks of a docker
    /// upload, which are read back once to assemble the blob.
    pub async fn commit_uncached(&self, staged: StagedBlob) -> Result<StoredBlob, CasError> {
        self.promote(staged, false).await
    }

    async fn promote(
        &self,
        staged: StagedBlob,
        write_through: bool,
    ) -> Result<StoredBlob, CasError> {
        let size_i64 =
            i64::try_from(staged.size).map_err(|_| CasError::SizeOverflow { size: staged.size })?;
        let candidate_s3_key = format!(
            "{}/{}",
            Self::blob_key(&staged.sha256),
            uuid::Uuid::new_v4()
        );

        let (ingest_token, s3_key) = loop {
            // The lease end and the staleness cutoff are compared with the
            // database's clock, so they are computed from it.
            let now = forge_db::db_now(&self.pool).await?;
            match forge_db::blob_dao::begin_ingest(
                &self.pool,
                &staged.sha256,
                size_i64,
                &candidate_s3_key,
                now + INGEST_LEASE,
                now - DELETE_RESERVATION_LEASE,
            )
            .await?
            {
                forge_db::blob_dao::BeginIngestOutcome::Ready { token, s3_key, .. } => {
                    break (token, s3_key)
                }
                forge_db::blob_dao::BeginIngestOutcome::DeletionInProgress => {
                    tokio::time::sleep(DELETION_WAIT).await;
                }
                forge_db::blob_dao::BeginIngestOutcome::CompleteStaleDeletion(reservation) => {
                    if let Err(error) = self
                        .store
                        .delete_blob(&reservation.sha256, &reservation.s3_key)
                        .await
                    {
                        // A failed response can be ambiguous: the delete may
                        // still complete after this call returns. Keep the
                        // reservation fenced instead of making its key
                        // reusable. A later owner will take over the stale
                        // reservation, finish deletion, and only then create a
                        // fresh blob incarnation.
                        return Err(error.into());
                    }
                    // A newer owner may have fenced us out. Either way, retry
                    // from the retained temp file and re-observe DB state.
                    let _ =
                        forge_db::blob_dao::finalize_delete_reservation(&self.pool, &reservation)
                            .await?;
                }
            }
        };
        let lease_guard = IngestLeaseGuard::start(self.pool.clone(), ingest_token);

        // Content addressing guarantees an existing object is byte-identical.
        // The live ingest lease prevents a deleter from racing this check/put.
        let uploaded = match self.store.put_if_absent(&s3_key, &staged.read_path()).await {
            Ok(uploaded) => uploaded,
            Err(error) => {
                let _ = forge_db::blob_dao::abort_ingest(&self.pool, ingest_token).await;
                return Err(error.into());
            }
        };

        // Write-through: S3 has the object now, so the staged copy may join
        // the local blob cache instead of only being deleted.
        if let Some(cache) = self.store.cache().filter(|_| write_through) {
            cache
                .insert_staged(&staged.sha256, staged.size, &staged.temp_path)
                .await;
        }

        Ok(StoredBlob {
            sha256: staged.sha256,
            sha512_base64: staged.sha512_base64,
            size: staged.size,
            temp_path: staged.temp_path,
            file: staged.file,
            s3_key,
            uploaded,
            ingest_token,
            _lease_guard: lease_guard,
            _reservation: staged.reservation,
            _own_dir: staged.own_dir,
        })
    }

    /// Read a whole (small) stored blob into memory, through the local blob
    /// cache when there is one: a proxy's stored upstream document.
    pub async fn read_all(&self, blob: crate::read::BlobRef<'_>) -> Result<Vec<u8>, S3Error> {
        self.store.read_all(blob).await
    }

    /// Stage and immediately promote bytes. Callers that need to parse and
    /// authorize package identity before mutation should call [`Self::stage`]
    /// and [`Self::commit`] separately.
    pub async fn store<R>(&self, reader: R, max_bytes: u64) -> Result<StoredBlob, CasError>
    where
        R: AsyncRead + Unpin,
    {
        let staged = self.stage(reader, max_bytes).await?;
        self.commit(staged).await
    }
}

/// A reader adapter that stops the stream once more than `limit` bytes have been
/// read. It records the overflow in `exceeded` and returns an io error so the
/// surrounding `copy` aborts; the caller maps that to [`CasError::TooLarge`].
struct LimitedReader<R> {
    inner: R,
    remaining: u64,
    exceeded: bool,
}

impl<R> LimitedReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            remaining: limit,
            exceeded: false,
        }
    }
}

/// Reserves one permit of the staging budget per byte read, failing the read
/// (and flagging `exhausted`) when the budget has none left. The permits are
/// counted in `reservation` and given back when the staged file is dropped.
struct BudgetedReader<R> {
    inner: R,
    budget: Option<Arc<Semaphore>>,
    reservation: Option<Reservation>,
    exhausted: bool,
}

impl<R: AsyncRead + Unpin> AsyncRead for BudgetedReader<LimitedReader<R>> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let me = &mut *self;
        match Pin::new(&mut me.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let read = buf.filled().len() - before;
                let Some(budget) = me.budget.as_ref().filter(|_| read > 0) else {
                    return Poll::Ready(Ok(()));
                };
                // A read never exceeds the caller's buffer, far below u32::MAX.
                let permits = u32::try_from(read).unwrap_or(u32::MAX);
                match budget.try_acquire_many(permits) {
                    Ok(permit) => {
                        // Tracked (and given back) by `Reservation` instead.
                        permit.forget();
                        let reservation = me.reservation.get_or_insert_with(|| Reservation {
                            budget: budget.clone(),
                            bytes: 0,
                        });
                        reservation.bytes += u64::from(permits);
                        Poll::Ready(Ok(()))
                    }
                    Err(_) => {
                        me.exhausted = true;
                        Poll::Ready(Err(std::io::Error::other("staging budget exhausted")))
                    }
                }
            }
            other => other,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for LimitedReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let me = &mut *self;
        match Pin::new(&mut me.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let read = (buf.filled().len() - before) as u64;
                if read > me.remaining {
                    me.exceeded = true;
                    return Poll::Ready(Err(std::io::Error::other("max_bytes exceeded")));
                }
                me.remaining -= read;
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reservation of more than `u32::MAX` bytes (one staged file of 4 GiB
    /// or more) is given back whole.
    #[test]
    fn a_reservation_above_u32_is_given_back_whole() {
        const GIB: usize = 1 << 30;
        let budget = Arc::new(Semaphore::new(8 * GIB));
        let mut reservation = Reservation {
            budget: budget.clone(),
            bytes: 0,
        };
        for _ in 0..5 {
            budget.try_acquire_many(GIB as u32).unwrap().forget();
            reservation.bytes += GIB as u64;
        }
        assert_eq!(budget.available_permits(), 3 * GIB);
        drop(reservation);
        assert_eq!(budget.available_permits(), 8 * GIB);
    }
}
