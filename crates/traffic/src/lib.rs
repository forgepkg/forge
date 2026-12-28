//! Forge's traffic statistics: how many requests each client network made to
//! each repository on each day, from which country and autonomous system,
//! kept as Parquet files in the object store, so that any instance can show
//! the traffic of all of them (Admin → Traffic).
//!
//! * **Recording** ([`Recorder`]) is a counter update in memory, behind one
//!   short lock: no I/O on the request path. A request is counted under its
//!   day (UTC), its repository and its client network, with the bytes sent;
//!   one that addressed no repository under what it asked for ([`Area`]),
//!   its URL's path and the status it was answered with ([`Outside`]).
//! * **What a request is** comes from the layers that know it: the server's
//!   outermost middleware opens a [`Slot`] around the request, and the
//!   principal layer ([`note_client`]) and the handlers that resolve a
//!   repository ([`note_repository`]) fill it in.
//! * **Flushing** ([`Flusher`]) runs once a minute on every instance: it
//!   locates the client networks in the geolocation databases ([`geo`]) and
//!   writes what the minute counted as a small file, and once an hour the
//!   instance's whole file of the day in their place ([`layout`]). Both are
//!   named after the process ([`instance_id`]), so instances never write the
//!   same object.
//! * **Reading** ([`query`]) lists the files of a range of days in the
//!   object store, reads them (cached by ETag) and sums them: the view over
//!   all instances needs no call between them.
//! * **Pruning** ([`layout::prune`]) deletes the days past their retention
//!   ([`TrafficSettings`]); it is idempotent and runs on every instance.
//!
//! Client addresses are personal data: an IPv6 address is cut to its /64
//! before it is noted, and the files are kept two weeks by default
//! ([`DEFAULT_RETENTION_DAYS`]). The addresses can be switched off: requests
//! are then still counted by repository, country and autonomous system, the
//! address only looked up in memory before it is dropped.

mod area;
mod distinct;
pub mod geo;
pub mod layout;
pub mod objects;
pub mod query;
mod record;
mod rows;
mod settings;
mod slot;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

use std::sync::Arc;

pub use area::{Area, Outside};
pub use geo::{DbInfo, Geo, GeoKind, Location, INTERNAL, INTERNAL_ASN};
pub use layout::{instance_id, FlushReport, Flusher};
pub use objects::{Listed, MemoryObjects, Objects};
pub use record::{Drained, Event, PendingCounts, PendingKey, Recorder, OTHER};
pub use settings::{TrafficSettings, DEFAULT_RETENTION_DAYS, MAX_RETENTION_DAYS};
pub use slot::{note_client, note_repository, Noted, Slot};

/// What the server holds of the traffic statistics: this instance's
/// [`Recorder`] and [`Flusher`], the geolocation databases, the object store
/// the files go to, and the cache of the files read back.
#[derive(Clone)]
pub struct Traffic {
    /// Counts this instance's requests.
    pub recorder: Arc<Recorder>,
    /// The geolocation databases this instance loaded.
    pub geo: Arc<Geo>,
    /// Where the files are written and read.
    pub objects: Arc<dyn Objects>,
    /// This process's name in the files ([`instance_id`]).
    pub instance: Arc<str>,
    /// Files read back, decoded ([`query`]).
    pub cache: query::FileCache,
    /// Writes this instance's files. Shared, so that it outlives a restart
    /// of the worker and the last flush on shutdown adds to what the worker
    /// wrote instead of replacing it.
    flusher: Arc<tokio::sync::Mutex<Flusher>>,
    /// The settings last read and applied ([`Self::apply`]); `None` until a
    /// read succeeded. Shared, so that a restarted worker and the last flush
    /// on shutdown keep to them when the settings cannot be read.
    applied: Arc<std::sync::Mutex<Option<TrafficSettings>>>,
}

impl Traffic {
    /// The statistics of the instance `instance`, kept in `objects`.
    pub fn new(objects: Arc<dyn Objects>, instance: String) -> Traffic {
        let instance: Arc<str> = instance.into();
        Traffic {
            recorder: Arc::new(Recorder::new()),
            geo: Arc::new(Geo::default()),
            flusher: Arc::new(tokio::sync::Mutex::new(Flusher::new(
                objects.clone(),
                instance.clone(),
            ))),
            objects,
            instance,
            cache: query::FileCache::new(),
            applied: Arc::default(),
        }
    }

    /// Apply the settings just read: the recorder follows
    /// [`TrafficSettings::enabled`], and they are kept as [`Self::applied`].
    pub fn apply(&self, settings: &TrafficSettings) {
        self.recorder.set_enabled(settings.enabled);
        *self.applied.lock().unwrap_or_else(|e| e.into_inner()) = Some(settings.clone());
    }

    /// The settings last applied ([`Self::apply`]); `None` before the first
    /// read succeeded, when no defaults may stand in for them.
    pub fn applied(&self) -> Option<TrafficSettings> {
        self.applied
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Write what was counted since the last flush; drop it while
    /// `settings` say off.
    pub async fn flush(
        &self,
        settings: &TrafficSettings,
        now: chrono::DateTime<chrono::Utc>,
    ) -> FlushReport {
        self.write(settings, now, false).await
    }

    /// The last [`Self::flush`] before the process exits: it leaves whole day
    /// files.
    pub async fn flush_last(
        &self,
        settings: &TrafficSettings,
        now: chrono::DateTime<chrono::Utc>,
    ) -> FlushReport {
        self.write(settings, now, true).await
    }

    async fn write(
        &self,
        settings: &TrafficSettings,
        now: chrono::DateTime<chrono::Utc>,
        last: bool,
    ) -> FlushReport {
        let mut flusher = self.flusher.lock().await;
        flusher
            .flush(self.recorder.drain(), settings, &self.geo, now, last)
            .await
    }
}
