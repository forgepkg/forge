//! Where the files are, what writes them and what deletes them.
//!
//! Every key is under `traffic/v1/` in Forge's bucket:
//!
//! * `days/{date}/{instance}.parquet`: one instance's requests of a day
//!   (UTC), a row per repository (or URL outside them) and client network
//!   with their country and autonomous system; rewritten once an hour while
//!   the day lasts, at its end, and when the instance shuts down.
//! * `days/{date}/minutes/{instance}/{number}.parquet`: the requests that
//!   instance counted since its minute file before, the same rows; written
//!   once a minute, numbered from 1 a day.
//! * `geoip/{country,asn}.mmdb`: the geolocation databases
//!   ([`crate::geo`]).
//!
//! The files of a day are kept as long as the settings say
//! ([`TrafficSettings::retention_days`], two weeks by default).
//!
//! The minute files keep today's counts a minute old without writing the
//! whole day each minute: in a versioned bucket, every such write would leave
//! a copy of the day behind. No request is counted twice or lost meanwhile:
//!
//! * A day file names the last minute file it holds, in the file itself, and
//!   holds what the minute files up to that one hold, no more and no less. So
//!   a reader that finds both counts the later minute files alone, whether the
//!   others are about to be deleted or were left by a process that died before
//!   it could ([`crate::query`]).
//! * The minute files a day file holds are deleted with the flush after the
//!   one that wrote it: whoever listed them before it was written can still
//!   read them.
//! * A minute file that could not be written is written again under the same
//!   number, with what was counted since: whether the first write arrived or
//!   not, it is counted once.
//!
//! The minute files of a process that was killed (an hour's at most) stay
//! beside its day file until the day expires, and are read with it.
//!
//! They are in a directory of their own so that what reads the day files
//! alone (`days/{date}/*.parquet`: an instance of an older version, somebody's
//! DuckDB query) never counts a request twice either: it sees each hour once
//! it is over.
//!
//! Each instance writes only files named after itself ([`instance_id`]), so
//! two instances never write the same object and a restarted process (a new
//! name) never overwrites what its predecessor wrote.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use anyhow::Context as _;
use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use futures_util::{stream, StreamExt};

use crate::area::{Area, Outside};
use crate::geo::{Geo, Location};
use crate::objects::Objects;
use crate::record::{Drained, OTHER};
use crate::rows::{encode, DayRow};
use crate::TrafficSettings;

/// The prefix of the day files.
pub const DAYS: &str = "traffic/v1/days/";
/// The rows a day file holds before new client networks are counted as
/// [`OTHER`]: a bound on the memory and the file whatever the number of
/// addresses.
const MAX_DAY_ROWS: usize = 500_000;
/// The URLs of an [`Area`] a day tells apart before new ones are counted as
/// [`OTHER`]: a scanner that asks for random ones fills its area's alone.
const MAX_DAY_PATHS: usize = 1_000;
/// The rows of a day that may name a URL: past them, requests to no
/// repository are counted by area, status and client network.
const MAX_DAY_PATH_ROWS: usize = 100_000;
/// The directory of the minute files in a day's.
const MINUTES_DIR: &str = "minutes/";
/// Deletes and reads in flight at once.
pub(crate) const CONCURRENCY: usize = 16;

const DAY: i64 = 86_400;
const HOUR: i64 = 3_600;

/// The UTC date of `day` (Unix seconds), as the keys write it.
pub(crate) fn date(day: i64) -> String {
    Utc.timestamp_opt(day, 0)
        .single()
        .map(|t| t.format("%Y-%m-%d").to_string())
        .unwrap_or_default()
}

/// The start of the day `date` (`YYYY-MM-DD`) names, in Unix seconds.
pub(crate) fn day_of(date: &str) -> Option<i64> {
    Some(
        NaiveDate::parse_from_str(date, "%Y-%m-%d")
            .ok()?
            .and_hms_opt(0, 0, 0)?
            .and_utc()
            .timestamp(),
    )
}

/// The prefix of the files of `day`.
pub fn day_prefix(day: i64) -> String {
    format!("{DAYS}{}/", date(day))
}

/// The key of `instance`'s file of `day`.
pub fn day_key(day: i64, instance: &str) -> String {
    format!("{}{instance}.parquet", day_prefix(day))
}

/// The day and the instance `key`, a day file's key, names; `None` for a
/// key Forge did not write.
pub fn parse_day_key(key: &str) -> Option<(i64, String)> {
    let (date, name) = key.strip_prefix(DAYS)?.split_once('/')?;
    let instance = name.strip_suffix(".parquet")?;
    if instance.is_empty() || instance.contains('/') {
        return None;
    }
    Some((day_of(date)?, instance.to_string()))
}

/// The key of `instance`'s minute file `number` of `day`.
pub fn minute_key(day: i64, instance: &str, number: u32) -> String {
    format!(
        "{}{MINUTES_DIR}{instance}/{number:04}.parquet",
        day_prefix(day)
    )
}

/// The day, the instance and the number `key`, a minute file's key, names;
/// `None` for any other key.
pub fn parse_minute_key(key: &str) -> Option<(i64, String, u32)> {
    let (date, name) = key.strip_prefix(DAYS)?.split_once('/')?;
    let (instance, number) = name.strip_prefix(MINUTES_DIR)?.split_once('/')?;
    let number = number.strip_suffix(".parquet")?.parse().ok()?;
    if instance.is_empty() {
        return None;
    }
    Some((day_of(date)?, instance.to_string(), number))
}

/// This process's name in the files: its host name (`-` for anything a
/// host name does not hold), when it started and a random suffix, so that
/// two processes never share one. No `.`, `_` or `/` but the separators.
pub fn instance_id(host: Option<&str>, started_at: DateTime<Utc>) -> String {
    let host: String = host
        .unwrap_or("forge")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .take(63)
        .collect();
    let host = if host.is_empty() {
        "forge".into()
    } else {
        host
    };
    format!(
        "{host}_{}_{:04x}",
        started_at.format("%Y%m%dT%H%M%SZ"),
        rand::random::<u16>()
    )
}

/// The host name and start time an [`instance_id`] holds.
pub fn instance_parts(id: &str) -> (String, Option<DateTime<Utc>>) {
    let mut parts = id.split('_');
    let host = parts.next().unwrap_or_default().to_string();
    let started = parts.next().and_then(|t| {
        chrono::NaiveDateTime::parse_from_str(t, "%Y%m%dT%H%M%SZ")
            .ok()
            .map(|t| t.and_utc())
    });
    (host, started)
}

/// What a day's row is counted under. With client addresses, the network
/// (its country and autonomous system are looked up when the file is
/// written); without, the country and autonomous system, looked up before
/// the address is dropped.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct RowKey {
    repository: String,
    outside: Option<Outside>,
    network: String,
    country: String,
    asn: u32,
}

#[derive(Debug, Clone, Default)]
struct RowCounts {
    requests: u64,
    bytes: u64,
    /// The last address seen (an IPv6 address's /64 alone, as noted); `""`
    /// without addresses.
    address: String,
    /// The autonomous system's organisation, for a row without a network.
    as_org: String,
}

impl RowCounts {
    fn add(&mut self, more: &RowCounts) {
        self.requests += more.requests;
        self.bytes += more.bytes;
        if !more.address.is_empty() {
            self.address.clone_from(&more.address);
        }
        if !more.as_org.is_empty() {
            self.as_org.clone_from(&more.as_org);
        }
    }
}

/// One instance's counts of a day.
#[derive(Debug, Default)]
struct Day {
    rows: BTreeMap<RowKey, RowCounts>,
    /// What of them is in no minute file yet.
    pending: BTreeMap<RowKey, RowCounts>,
    /// The number of the last minute file written.
    minute: u32,
    /// The number of the last minute file the day file holds.
    compacted: u32,
    /// The number of the last minute file deleted.
    deleted: u32,
    /// The hour (since 1970) the day file was last written in, or the first
    /// request was counted in.
    hour: i64,
    /// The URLs of the rows, by area.
    paths: HashMap<Area, HashSet<String>>,
    /// The rows that name one.
    path_rows: usize,
    /// Where each network is, looked up once a day (again while unknown).
    located: HashMap<String, Location>,
}

impl Day {
    /// Whether the day file lacks some of the counts.
    fn unfinished(&self) -> bool {
        !self.pending.is_empty() || self.minute > self.compacted
    }

    /// Count the row of `key` under [`OTHER`] URLs when it is new and there
    /// is no room for its URL.
    fn bound_path(&mut self, key: &mut RowKey) {
        if self.rows.contains_key(key) {
            return;
        }
        let Some(outside) = key.outside.as_mut().filter(|o| o.path != OTHER) else {
            return;
        };
        let known = self.paths.entry(outside.area).or_default();
        let room = self.path_rows < MAX_DAY_PATH_ROWS
            && (known.len() < MAX_DAY_PATHS || known.contains(&outside.path));
        if room {
            known.insert(outside.path.clone());
            self.path_rows += 1;
        } else {
            outside.path = OTHER.to_string();
        }
    }
}

/// What a flush did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FlushReport {
    /// Files written.
    pub files: usize,
    /// Files that could not be written (written with the next flush).
    pub failures: usize,
}

/// Writes one instance's day files.
pub struct Flusher {
    objects: Arc<dyn Objects>,
    instance: Arc<str>,
    days: BTreeMap<i64, Day>,
}

fn signed(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

impl Flusher {
    /// The flusher of `instance`, writing to `objects`.
    pub fn new(objects: Arc<dyn Objects>, instance: Arc<str>) -> Flusher {
        Flusher {
            objects,
            instance,
            days: BTreeMap::new(),
        }
    }

    /// Add `drained` to its days, locating the client networks with `geo`,
    /// and write a minute file for each day that changed; with the first
    /// flush of an hour, also the day files that lack some of them. With
    /// `last`, the flush before the process exits, every day file is written.
    /// A file that cannot be written is written with the next flush.
    ///
    /// While `settings` say off, `drained` is dropped and nothing is
    /// written: requests counted before this instance learned that
    /// recording was turned off, too. The days written before stay in
    /// memory, since a day's file is written whole should recording be
    /// turned on again.
    ///
    /// Dropped before it is done, it leaves nothing half counted: the next
    /// flush writes what this one did not know to be written.
    pub async fn flush(
        &mut self,
        drained: Drained,
        settings: &TrafficSettings,
        geo: &Geo,
        now: DateTime<Utc>,
        last: bool,
    ) -> FlushReport {
        let hour = now.timestamp().div_euclid(HOUR);
        let drained = if settings.enabled {
            drained
        } else {
            Drained::default()
        };
        if drained.overflowed > 0 {
            tracing::warn!(
                requests = drained.overflowed,
                "more client networks than the traffic statistics hold between two flushes; \
                 counted as `other`"
            );
        }
        for (key, counts) in drained.counts {
            let day = self.days.entry(key.day).or_insert_with(|| Day {
                hour,
                ..Day::default()
            });
            let address = counts.address.map(|a| a.to_string()).unwrap_or_default();
            let mut row = if !settings.client_addresses || key.network.is_empty() {
                // No network to keep: locate the address now, then drop it.
                let at = counts.address.map(|a| geo.locate(a)).unwrap_or_default();
                (
                    RowKey {
                        repository: key.repository,
                        outside: key.outside,
                        network: String::new(),
                        country: at.country,
                        asn: at.asn,
                    },
                    String::new(),
                    at.as_org,
                )
            } else {
                (
                    RowKey {
                        repository: key.repository,
                        outside: key.outside,
                        network: key.network,
                        country: String::new(),
                        asn: 0,
                    },
                    address,
                    String::new(),
                )
            };
            day.bound_path(&mut row.0);
            if day.rows.len() >= MAX_DAY_ROWS && !day.rows.contains_key(&row.0) {
                row.0.network = OTHER.to_string();
                row.1.clear();
            }
            let (row_key, address, as_org) = row;
            let counts = RowCounts {
                requests: counts.requests,
                bytes: counts.bytes,
                address,
                as_org,
            };
            day.pending.entry(row_key.clone()).or_default().add(&counts);
            day.rows.entry(row_key).or_default().add(&counts);
        }

        let mut report = FlushReport::default();
        let objects = &*self.objects;
        if settings.enabled {
            // Every day's minute file first: they are small, and once they
            // are written nothing is lost should the rest not be.
            for (start, day) in &mut self.days {
                write_minute(objects, &self.instance, *start, day, geo, &mut report).await;
            }
            for (start, day) in &mut self.days {
                delete_compacted(objects, &self.instance, *start, day).await;
                if !day.pending.is_empty() || day.minute == day.compacted {
                    continue;
                }
                if last || day.hour != hour {
                    compact(objects, &self.instance, *start, day, geo, hour, &mut report).await;
                    if last {
                        delete_compacted(objects, &self.instance, *start, day).await;
                    }
                }
            }
        }
        // Keep today and yesterday (a request that ended after midnight
        // counts in its own day), and any day not written yet but for a
        // week at most.
        let today = now.timestamp().div_euclid(DAY) * DAY;
        self.days.retain(|start, day| {
            *start >= today - DAY || (day.unfinished() && *start >= today - 7 * DAY)
        });
        report
    }
}

/// Store `file` at `key`, and count it in `report`. Returns whether it is
/// known to be there.
async fn put(
    objects: &dyn Objects,
    key: &str,
    file: anyhow::Result<Vec<u8>>,
    report: &mut FlushReport,
) -> bool {
    let written = match file {
        Ok(body) => objects.put(key, body).await,
        Err(e) => Err(e),
    };
    match written {
        Ok(()) => {
            report.files += 1;
            true
        }
        Err(e) => {
            report.failures += 1;
            tracing::warn!(error = %e, key, "cannot write the traffic statistics");
            false
        }
    }
}

/// Write what `day` counted since its last minute file as the next one.
async fn write_minute(
    objects: &dyn Objects,
    instance: &str,
    start: i64,
    day: &mut Day,
    geo: &Geo,
    report: &mut FlushReport,
) {
    if day.pending.is_empty() {
        return;
    }
    let number = day.minute + 1;
    let rows = day_rows(start, &day.pending, &mut day.located, geo);
    let key = minute_key(start, instance, number);
    if put(objects, &key, encode(&rows, 0), report).await {
        day.minute = number;
        day.pending.clear();
    }
}

/// Write the day file of `day`, whose counts are all in its minute files.
async fn compact(
    objects: &dyn Objects,
    instance: &str,
    start: i64,
    day: &mut Day,
    geo: &Geo,
    hour: i64,
    report: &mut FlushReport,
) {
    let rows = day_rows(start, &day.rows, &mut day.located, geo);
    let key = day_key(start, instance);
    if put(objects, &key, encode(&rows, day.minute), report).await {
        day.compacted = day.minute;
        day.hour = hour;
    }
}

/// Delete the minute files the day file of `day` holds. One that cannot be
/// deleted is no failure, since nobody counts it: the next flush tries again.
async fn delete_compacted(objects: &dyn Objects, instance: &str, start: i64, day: &mut Day) {
    let keys = (day.deleted + 1..=day.compacted).map(|n| minute_key(start, instance, n));
    match delete_all(objects, keys.collect()).await {
        Ok(()) => day.deleted = day.compacted,
        Err(e) => tracing::warn!(
            error = %e,
            "cannot delete the traffic statistics' minute files that their day file holds"
        ),
    }
}

/// Delete `keys`, all that can be; the first error if one cannot.
async fn delete_all(objects: &dyn Objects, keys: Vec<String>) -> anyhow::Result<()> {
    let failures: Vec<anyhow::Error> = stream::iter(keys)
        .map(|key| async move { objects.delete(&key).await })
        .buffer_unordered(CONCURRENCY)
        .filter_map(|result| async move { result.err() })
        .collect()
        .await;
    failures.into_iter().next().map_or(Ok(()), Err)
}

/// The rows of `counted`, counts of the day `start`, with their networks'
/// places: the ones in `located`, or looked up with `geo` and kept there.
fn day_rows(
    start: i64,
    counted: &BTreeMap<RowKey, RowCounts>,
    located: &mut HashMap<String, Location>,
    geo: &Geo,
) -> Vec<DayRow> {
    let mut rows = Vec::with_capacity(counted.len());
    for (key, counts) in counted {
        let at = if key.network.is_empty() || key.network == OTHER || counts.address.is_empty() {
            Location {
                country: key.country.clone(),
                asn: key.asn,
                as_org: counts.as_org.clone(),
            }
        } else {
            let known = located.get(&key.network);
            if known.is_some_and(|l| !l.country.is_empty() || l.asn != 0) {
                known.cloned().unwrap_or_default()
            } else {
                let at = counts
                    .address
                    .parse()
                    .map(|ip| geo.locate(ip))
                    .unwrap_or_default();
                located.insert(key.network.clone(), at.clone());
                at
            }
        };
        let (area, path, status) = key.outside.as_ref().map_or(("", "", 0), |o| {
            (o.area.as_str(), o.path.as_str(), i64::from(o.status))
        });
        rows.push(DayRow {
            day: start,
            repository: key.repository.clone(),
            area: area.to_string(),
            path: path.to_string(),
            status,
            network: key.network.clone(),
            address: counts.address.clone(),
            country: at.country,
            asn: i64::from(at.asn),
            as_org: at.as_org,
            requests: signed(counts.requests),
            bytes: signed(counts.bytes),
        });
    }
    rows
}

/// Delete the files of the days past `settings`' retention, whoever wrote them.
/// Idempotent and safe on every instance at once. Returns how many files it
/// deleted.
pub async fn prune(
    objects: &dyn Objects,
    settings: &TrafficSettings,
    now: DateTime<Utc>,
) -> anyhow::Result<usize> {
    let today = now.timestamp().div_euclid(DAY) * DAY;
    let oldest_kept = today - i64::from(settings.retention_days.max(1) - 1) * DAY;
    let mut expired = Vec::new();
    for dir in objects.list_dirs(DAYS).await? {
        let Some(day) = dir
            .strip_prefix(DAYS)
            .and_then(|d| d.strip_suffix('/'))
            .and_then(day_of)
        else {
            continue;
        };
        if day < oldest_kept {
            expired.extend(objects.list(&dir).await?.into_iter().map(|o| o.key));
        }
    }
    let deleted = expired.len();
    delete_all(objects, expired)
        .await
        .context("cannot delete expired traffic statistics")?;
    Ok(deleted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geo::GeoKind;
    use crate::objects::MemoryObjects;
    use crate::record::{Event, Recorder};
    use crate::rows::decode;
    use crate::slot::Noted;
    use crate::testing::{asn_db, country_db};

    fn t(rfc3339: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(rfc3339).unwrap().to_utc()
    }

    #[test]
    fn keys_name_what_they_hold() {
        let day = t("2026-10-30T00:00:00Z").timestamp();
        let key = day_key(day, "web-1_x_0001");
        assert_eq!(key, "traffic/v1/days/2026-10-30/web-1_x_0001.parquet");
        assert_eq!(parse_key_ok(&key), (day, "web-1_x_0001".to_string()));
        assert!(parse_day_key("traffic/v1/days/2026-13-30/a.parquet").is_none());
        assert!(parse_day_key("traffic/v1/days/2026-10-30/a.csv").is_none());
        assert!(parse_day_key("traffic/v1/geoip/country.mmdb").is_none());

        let minute = minute_key(day, "web-1_x_0001", 7);
        assert_eq!(
            minute,
            "traffic/v1/days/2026-10-30/minutes/web-1_x_0001/0007.parquet"
        );
        assert_eq!(
            parse_minute_key(&minute),
            Some((day, "web-1_x_0001".to_string(), 7))
        );
        assert!(parse_minute_key(&key).is_none());
        assert!(
            parse_day_key(&minute).is_none(),
            "nobody takes it for a day file, older versions included"
        );
    }

    fn parse_key_ok(key: &str) -> (i64, String) {
        parse_day_key(key).unwrap()
    }

    #[test]
    fn an_instance_id_holds_its_host_and_start() {
        let started = t("2026-10-30T14:05:01Z");
        let id = instance_id(Some("forge-7d9f.pod_x"), started);
        assert!(id.starts_with("forge-7d9f-pod-x_20261030T140501Z_"), "{id}");
        assert_eq!(
            instance_parts(&id),
            ("forge-7d9f-pod-x".to_string(), Some(started))
        );
        assert!(instance_id(None, started).starts_with("forge_"));
    }

    fn event(at: &str, client: &str, repository: Option<&str>) -> Event {
        Event {
            at: t(at),
            bytes: 10,
            outside: Outside {
                area: Area::Ui,
                path: "/login".into(),
                status: 200,
            },
            noted: Noted {
                client: client.parse().ok(),
                network: Some(client.into()),
                repository: repository.map(str::to_string),
            },
        }
    }

    fn geo() -> Geo {
        let geo = Geo::default();
        geo.load(
            GeoKind::Country,
            country_db(&[("192.0.2.0/24", "DE")]),
            "1".into(),
        )
        .unwrap();
        geo.load(
            GeoKind::Asn,
            asn_db(&[("192.0.2.0/24", 64_500, "Example AS")]),
            "1".into(),
        )
        .unwrap();
        geo
    }

    async fn rows(objects: &MemoryObjects, key: &str) -> Vec<DayRow> {
        decode(objects.get(key).await.unwrap().unwrap())
            .unwrap()
            .rows
    }

    #[tokio::test]
    async fn a_flush_writes_the_day_with_countries_and_networks() {
        let objects = Arc::new(MemoryObjects::default());
        let mut flusher = Flusher::new(objects.clone(), "a".into());
        let settings = TrafficSettings::default();
        let geo = geo();
        let recorder = Recorder::new();
        recorder.set_enabled(true);
        recorder.record(event("2026-10-30T14:00:10Z", "192.0.2.1", Some("npm")));
        recorder.record(event("2026-10-30T14:00:20Z", "192.0.2.1", Some("npm")));
        recorder.record(event("2026-10-30T14:01:20Z", "198.51.100.2", None));
        let now = t("2026-10-30T14:02:00Z");
        let report = flusher
            .flush(recorder.drain(), &settings, &geo, now, false)
            .await;
        assert_eq!(
            report,
            FlushReport {
                files: 1,
                failures: 0
            }
        );

        recorder.record(event("2026-10-30T14:03:00Z", "192.0.2.1", Some("npm")));
        flusher
            .flush(recorder.drain(), &settings, &geo, now, true)
            .await;
        let day = rows(&objects, "traffic/v1/days/2026-10-30/a.parquet").await;
        assert_eq!(day.len(), 2);
        let npm = day.iter().find(|r| r.repository == "npm").unwrap();
        assert_eq!((npm.requests, npm.bytes), (3, 30), "added up over flushes");
        assert_eq!(
            (
                npm.network.as_str(),
                npm.country.as_str(),
                npm.asn,
                npm.as_org.as_str()
            ),
            ("192.0.2.1", "DE", 64_500, "Example AS")
        );
        assert_eq!(
            (npm.area.as_str(), npm.path.as_str(), npm.status),
            ("", "", 0)
        );
        let other = day.iter().find(|r| r.repository.is_empty()).unwrap();
        assert_eq!(
            (other.area.as_str(), other.path.as_str(), other.status),
            ("ui", "/login", 200)
        );
        assert_eq!(
            (other.country.as_str(), other.asn),
            ("", 0),
            "not in the databases"
        );

        // Nothing new: nothing written.
        let report = flusher
            .flush(recorder.drain(), &settings, &geo, now, false)
            .await;
        assert_eq!(report.files, 0);
        // The next day: the day before is still kept, the one before that is not.
        recorder.record(event("2026-10-31T00:00:05Z", "192.0.2.1", Some("npm")));
        flusher
            .flush(
                recorder.drain(),
                &settings,
                &geo,
                t("2026-11-01T00:00:10Z"),
                true,
            )
            .await;
        assert!(objects
            .keys()
            .contains(&"traffic/v1/days/2026-10-31/a.parquet".to_string()));
        assert_eq!(flusher.days.len(), 1);
    }

    #[tokio::test]
    async fn the_minutes_of_an_hour_become_the_day_file() {
        let objects = Arc::new(MemoryObjects::default());
        let mut flusher = Flusher::new(objects.clone(), "a".into());
        let settings = TrafficSettings::default();
        let geo = geo();
        let recorder = Recorder::new();
        recorder.set_enabled(true);
        let day = "traffic/v1/days/2026-10-30/a.parquet";
        let minute = |n: u32| minute_key(day_of("2026-10-30").unwrap(), "a", n);
        let mut flush = async |request: Option<&str>, now: &str| {
            if let Some(at) = request {
                recorder.record(event(at, "192.0.2.1", Some("npm")));
            }
            flusher
                .flush(recorder.drain(), &settings, &geo, t(now), false)
                .await
                .files
        };

        // A file a minute, each with its minute's requests.
        for (at, now) in [
            ("2026-10-30T22:57:59Z", "2026-10-30T22:58:02Z"),
            ("2026-10-30T22:58:59Z", "2026-10-30T22:59:02Z"),
        ] {
            assert_eq!(flush(Some(at), now).await, 1);
        }
        assert_eq!(objects.keys(), [minute(1), minute(2)]);
        assert_eq!(rows(&objects, &minute(2)).await[0].requests, 1);

        // The hour is over: the day file holds them and the last minute's.
        // They are deleted a minute later, not under a reader's feet.
        let at = Some("2026-10-30T22:59:59Z");
        assert_eq!(flush(at, "2026-10-30T23:00:02Z").await, 2);
        assert_eq!(rows(&objects, day).await[0].requests, 3);
        let held = decode(objects.get(day).await.unwrap().unwrap()).unwrap();
        assert_eq!(held.minutes, 3);
        let keys = [day.to_string(), minute(1), minute(2), minute(3)];
        assert_eq!(objects.keys(), keys);
        assert_eq!(flush(None, "2026-10-30T23:01:02Z").await, 0);
        assert_eq!(objects.keys(), [day]);

        // The day is over: its file is whole after the first flush of the
        // next one, and the new day starts with a minute file of its own.
        let at = Some("2026-10-30T23:59:59Z");
        recorder.record(event("2026-10-31T00:00:01Z", "192.0.2.1", None));
        assert_eq!(flush(at, "2026-10-31T00:00:02Z").await, 3);
        assert_eq!(rows(&objects, day).await[0].requests, 4);
        let next = day_of("2026-10-31").unwrap();
        assert_eq!(
            objects.keys(),
            [day.to_string(), minute(4), minute_key(next, "a", 1)]
        );
    }

    #[tokio::test]
    async fn nothing_is_written_while_recording_is_off() {
        let objects = Arc::new(MemoryObjects::default());
        let mut flusher = Flusher::new(objects.clone(), "a".into());
        let on = TrafficSettings::default();
        let off = TrafficSettings {
            enabled: false,
            ..TrafficSettings::default()
        };
        let recorder = Recorder::new();
        recorder.set_enabled(true);
        let key = "traffic/v1/days/2026-10-30/a.parquet";
        recorder.record(event("2026-10-30T14:00:10Z", "192.0.2.1", Some("npm")));
        let report = flusher
            .flush(
                recorder.drain(),
                &on,
                &geo(),
                t("2026-10-30T14:01:02Z"),
                true,
            )
            .await;
        assert_eq!(report.files, 2, "the minute's and the day's");

        // Counted before this instance knew: turned off on another one.
        recorder.record(event("2026-10-30T14:01:10Z", "192.0.2.2", Some("npm")));
        let report = flusher
            .flush(
                recorder.drain(),
                &off,
                &geo(),
                t("2026-10-30T14:02:02Z"),
                true,
            )
            .await;
        assert_eq!(report, FlushReport::default());
        assert_eq!(rows(&objects, key).await.len(), 1);

        // Turned on again the same day: the file keeps what it held, and
        // what was dropped does not come back.
        recorder.record(event("2026-10-30T14:03:10Z", "192.0.2.3", Some("npm")));
        flusher
            .flush(
                recorder.drain(),
                &on,
                &geo(),
                t("2026-10-30T14:04:02Z"),
                true,
            )
            .await;
        let mut networks: Vec<_> = rows(&objects, key)
            .await
            .into_iter()
            .map(|r| r.network)
            .collect();
        networks.sort();
        assert_eq!(networks, ["192.0.2.1", "192.0.2.3"]);
    }

    #[tokio::test]
    async fn without_addresses_rows_keep_the_country_alone() {
        let objects = Arc::new(MemoryObjects::default());
        let mut flusher = Flusher::new(objects.clone(), "a".into());
        let settings = TrafficSettings {
            client_addresses: false,
            ..TrafficSettings::default()
        };
        let recorder = Recorder::new();
        recorder.set_enabled(true);
        recorder.record(event("2026-10-30T14:00:10Z", "192.0.2.1", Some("npm")));
        recorder.record(event("2026-10-30T14:00:20Z", "192.0.2.2", Some("npm")));
        let now = t("2026-10-30T14:02:00Z");
        flusher
            .flush(recorder.drain(), &settings, &geo(), now, true)
            .await;
        let day = rows(&objects, "traffic/v1/days/2026-10-30/a.parquet").await;
        assert_eq!(day.len(), 1, "both addresses in one row");
        assert_eq!(
            (
                day[0].network.as_str(),
                day[0].address.as_str(),
                day[0].country.as_str()
            ),
            ("", "", "DE")
        );
        assert_eq!((day[0].requests, day[0].asn), (2, 64_500));
    }

    #[tokio::test]
    async fn an_areas_urls_are_bounded_on_their_own() {
        let objects = Arc::new(MemoryObjects::default());
        let mut flusher = Flusher::new(objects.clone(), "a".into());
        let recorder = Recorder::new();
        recorder.set_enabled(true);
        let ask = |area: Area, path: String| {
            recorder.record(Event {
                outside: Outside {
                    area,
                    path,
                    status: 200,
                },
                ..event("2026-10-30T14:00:10Z", "192.0.2.1", None)
            });
        };
        let now = t("2026-10-30T14:02:00Z");
        let settings = TrafficSettings::default();
        for n in 0..MAX_DAY_PATHS + 5 {
            ask(Area::Ui, format!("/{n}"));
        }
        flusher
            .flush(recorder.drain(), &settings, &geo(), now, true)
            .await;
        ask(Area::Ui, "/one-more".into());
        ask(Area::AdminApi, "/admin/users".into());
        flusher
            .flush(recorder.drain(), &settings, &geo(), now, true)
            .await;
        let day = rows(&objects, "traffic/v1/days/2026-10-30/a.parquet").await;
        assert_eq!(day.len(), MAX_DAY_PATHS + 2);
        let other = day.iter().find(|r| r.path == OTHER).unwrap();
        assert_eq!((other.area.as_str(), other.requests), ("ui", 6));
        assert!(day.iter().any(|r| r.path == "/admin/users"));
    }

    #[tokio::test]
    async fn pruning_deletes_the_days_past_the_retention() {
        let objects = MemoryObjects::default();
        let day = |d: &str| t(&format!("{d}T00:00:00Z")).timestamp();
        for key in [
            day_key(day("2026-07-31"), "a"),
            minute_key(day("2026-07-31"), "b", 3),
            day_key(day("2026-08-01"), "a"),
            day_key(day("2026-08-01"), "b"),
            day_key(day("2026-10-15"), "a"),
            day_key(day("2026-10-16"), "a"),
            day_key(day("2026-10-30"), "a"),
            "traffic/v1/days/not-a-date/x.parquet".to_string(),
            "traffic/v1/geoip/country.mmdb".to_string(),
        ] {
            objects.put(&key, vec![1]).await.unwrap();
        }
        // 90 days up to 2026-10-29: from 2026-08-01 on.
        let ninety = TrafficSettings {
            retention_days: 90,
            ..TrafficSettings::default()
        };
        let deleted = prune(&objects, &ninety, t("2026-10-29T12:00:00Z"))
            .await
            .unwrap();
        assert_eq!(deleted, 2);
        assert_eq!(
            objects.keys(),
            vec![
                "traffic/v1/days/2026-08-01/a.parquet",
                "traffic/v1/days/2026-08-01/b.parquet",
                "traffic/v1/days/2026-10-15/a.parquet",
                "traffic/v1/days/2026-10-16/a.parquet",
                "traffic/v1/days/2026-10-30/a.parquet",
                "traffic/v1/days/not-a-date/x.parquet",
                "traffic/v1/geoip/country.mmdb",
            ]
        );
        // The default, two weeks up to 2026-10-29: from 2026-10-16 on.
        let deleted = prune(
            &objects,
            &TrafficSettings::default(),
            t("2026-10-29T12:00:00Z"),
        )
        .await
        .unwrap();
        assert_eq!(deleted, 3);
        assert_eq!(
            objects.keys(),
            vec![
                "traffic/v1/days/2026-10-16/a.parquet",
                "traffic/v1/days/2026-10-30/a.parquet",
                "traffic/v1/days/not-a-date/x.parquet",
                "traffic/v1/geoip/country.mmdb",
            ]
        );
    }
}
