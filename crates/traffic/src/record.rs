//! Counting requests in memory until the next flush.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use chrono::{DateTime, Utc};

use crate::area::Outside;
use crate::slot::Noted;

/// The keys counted between two flushes before new client networks are
/// counted as [`OTHER`]: a bound whatever the number of addresses.
const MAX_PENDING: usize = 100_000;

/// The keys of those that may name a URL before new ones are counted under
/// [`OTHER`] URLs: a client that asks for random ones leaves room for the
/// other clients.
const MAX_PENDING_PATHS: usize = 20_000;

/// The network, and the URL, requests are counted under past a bound.
pub const OTHER: &str = "other";

const DAY: i64 = 86_400;

/// One answered request.
#[derive(Debug, Clone)]
pub struct Event {
    /// When the response was sent (its body done or cut off).
    pub at: DateTime<Utc>,
    /// Response body bytes sent.
    pub bytes: u64,
    /// What the request asked for and how it was answered: it is counted
    /// there unless it addressed a repository.
    pub outside: Outside,
    /// What the layers of the request noted ([`crate::Slot`]).
    pub noted: Noted,
}

/// What requests are counted under until the next flush.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PendingKey {
    /// The start of the day (UTC), in Unix seconds.
    pub day: i64,
    /// `""` for none.
    pub repository: String,
    /// What the requests to no repository asked for; `None` with a
    /// repository.
    pub outside: Option<Outside>,
    /// `""` for none.
    pub network: String,
}

/// The counts of a [`PendingKey`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PendingCounts {
    pub requests: u64,
    pub bytes: u64,
    /// The last address of the network seen. Kept in memory until the
    /// flush looks up its country and autonomous system, even with client
    /// addresses switched off.
    pub address: Option<IpAddr>,
}

impl PendingKey {
    /// Whether it names a URL ([`MAX_PENDING_PATHS`]).
    fn names_path(&self) -> bool {
        self.outside.as_ref().is_some_and(|o| o.path != OTHER)
    }
}

/// What was counted since the last flush.
#[derive(Debug, Default)]
struct Pending {
    counts: HashMap<PendingKey, PendingCounts>,
    /// The keys that name a URL.
    paths: usize,
}

/// What a flush takes from the [`Recorder`].
#[derive(Debug, Default)]
pub struct Drained {
    pub counts: Vec<(PendingKey, PendingCounts)>,
    /// Requests counted under [`OTHER`] for want of room.
    pub overflowed: u64,
}

/// Counts this instance's requests until the next flush.
#[derive(Debug)]
pub struct Recorder {
    enabled: AtomicBool,
    overflowed: AtomicU64,
    pending: Mutex<Pending>,
}

impl Default for Recorder {
    fn default() -> Self {
        Recorder::new()
    }
}

impl Recorder {
    /// A recorder that counts nothing until [`Self::set_enabled`] has it
    /// count: the settings that say so are not read yet.
    pub fn new() -> Recorder {
        Recorder {
            enabled: AtomicBool::new(false),
            overflowed: AtomicU64::new(0),
            pending: Mutex::default(),
        }
    }

    /// Count requests from the next one on, or not.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    /// Whether requests are counted.
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Count `event`.
    pub fn record(&self, event: Event) {
        if !self.enabled() {
            return;
        }
        let Event {
            at,
            bytes,
            outside,
            noted,
        } = event;
        let mut key = PendingKey {
            day: at.timestamp().div_euclid(DAY) * DAY,
            outside: noted.repository.is_none().then_some(outside),
            repository: noted.repository.unwrap_or_default(),
            network: noted.network.unwrap_or_default(),
        };
        let mut address = noted.client;
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let mut new = !pending.counts.contains_key(&key);
        if new && key.names_path() && pending.paths >= MAX_PENDING_PATHS {
            if let Some(outside) = &mut key.outside {
                outside.path = OTHER.to_string();
            }
            new = !pending.counts.contains_key(&key);
        }
        if new && pending.counts.len() >= MAX_PENDING {
            key.network = OTHER.to_string();
            address = None;
            self.overflowed.fetch_add(1, Ordering::Relaxed);
            new = !pending.counts.contains_key(&key);
        }
        if new && key.names_path() {
            pending.paths += 1;
        }
        let counts = pending.counts.entry(key).or_default();
        counts.requests += 1;
        counts.bytes += bytes;
        if address.is_some() {
            counts.address = address;
        }
    }

    /// Take what was counted since the last call.
    pub fn drain(&self) -> Drained {
        let pending =
            std::mem::take(&mut *self.pending.lock().unwrap_or_else(PoisonError::into_inner));
        Drained {
            counts: pending.counts.into_iter().collect(),
            overflowed: self.overflowed.swap(0, Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::area::Area;
    use chrono::TimeZone;

    fn outside(area: Area, path: &str, status: u16) -> Outside {
        Outside {
            area,
            path: path.into(),
            status,
        }
    }

    fn event(secs: i64, network: &str, repository: Option<&str>) -> Event {
        Event {
            at: Utc.timestamp_opt(1_793_318_400 + secs, 0).unwrap(),
            bytes: 100,
            outside: outside(Area::Ui, "/", 200),
            noted: Noted {
                client: network.parse().ok(),
                network: Some(network.into()),
                repository: repository.map(str::to_string),
            },
        }
    }

    #[test]
    fn requests_are_counted_by_day_repository_and_network() {
        let r = Recorder::new();
        r.set_enabled(true);
        r.record(event(10, "192.0.2.1", Some("npm")));
        r.record(event(20, "192.0.2.1", Some("npm")));
        r.record(event(30, "192.0.2.1", None));
        r.record(event(DAY + 1, "192.0.2.1", Some("npm")));
        let mut counts = r.drain().counts;
        counts.sort_by_key(|(k, _)| (k.day, k.repository.clone()));
        assert_eq!(counts.len(), 3);
        assert_eq!(counts[0].0.repository, "");
        assert_eq!(counts[0].0.outside, Some(outside(Area::Ui, "/", 200)));
        assert_eq!(
            counts[1].0.outside, None,
            "a repository's requests have none"
        );
        assert_eq!(counts[1].1.requests, 2);
        assert_eq!(counts[1].1.bytes, 200);
        assert_eq!(counts[1].1.address, "192.0.2.1".parse().ok());
        assert_eq!(counts[2].0.day, 1_793_318_400 + DAY);
        assert!(r.drain().counts.is_empty(), "drained");
    }

    #[test]
    fn requests_to_no_repository_are_counted_by_url_and_status() {
        let r = Recorder::new();
        r.set_enabled(true);
        let login = |status| outside(Area::SignInPassword, "/auth/login", status);
        for asked in [login(200), login(401), login(200)] {
            r.record(Event {
                outside: asked,
                ..event(10, "192.0.2.1", None)
            });
        }
        let mut counts = r.drain().counts;
        counts.sort_by_key(|(k, _)| k.outside.clone());
        let counts: Vec<_> = counts
            .into_iter()
            .map(|(k, c)| (k.outside.unwrap(), c.requests))
            .collect();
        assert_eq!(counts, vec![(login(200), 2), (login(401), 1)]);
    }

    #[test]
    fn random_urls_leave_room_for_the_other_clients() {
        let r = Recorder::new();
        r.set_enabled(true);
        for n in 0..MAX_PENDING_PATHS + 10 {
            r.record(Event {
                outside: outside(Area::Ui, &format!("/{n}"), 200),
                ..event(10, "192.0.2.1", None)
            });
        }
        r.record(event(20, "192.0.2.2", Some("npm")));
        r.record(event(20, "192.0.2.2", None));
        let drained = r.drain();
        assert_eq!(drained.overflowed, 0, "every client is kept");
        let other = |network: &str| {
            drained
                .counts
                .iter()
                .find(|(k, _)| {
                    k.network == network && k.outside.as_ref().is_some_and(|o| o.path == OTHER)
                })
                .map(|(_, c)| c.requests)
        };
        assert_eq!(other("192.0.2.1"), Some(10));
        assert_eq!(other("192.0.2.2"), Some(1));
        assert_eq!(drained.counts.len(), MAX_PENDING_PATHS + 3);
        r.record(event(30, "192.0.2.2", None));
        assert_eq!(
            r.drain().counts[0].0.outside,
            Some(outside(Area::Ui, "/", 200)),
            "a flush makes room"
        );
    }

    #[test]
    fn it_counts_while_it_is_switched_on_alone() {
        let r = Recorder::new();
        r.record(event(0, "192.0.2.1", None));
        assert!(r.drain().counts.is_empty(), "not switched on yet");
        r.set_enabled(true);
        r.record(event(1, "192.0.2.1", None));
        assert_eq!(r.drain().counts.len(), 1);
        r.set_enabled(false);
        r.record(event(2, "192.0.2.1", None));
        assert!(r.drain().counts.is_empty(), "switched off");
    }
}
