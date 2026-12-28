//! The memory an instance's upstream conversations hold at once.
//!
//! A proxy operation is a conversation with the upstream: the documents it
//! fetches stay in memory until its format has read them and answered, and
//! the format's reading takes more again (an npm packument's summaries: up
//! to about its size). Many reads at once of large documents (a Renovate run
//! asking for the full packuments of a project's dependencies) add up to
//! more than a process's memory limit, and a process killed for it fails
//! every request it was serving.
//!
//! So every conversation of the instance holds its documents' bytes in one
//! [`DocumentBudget`] (`proxy.max_metadata_memory_bytes`), as its [`Share`].
//! When a document does not fit, its conversation lets go of all its
//! documents, those of its earlier rounds too, gives its share back, and
//! waits until others have given back enough for all of them at once. Then
//! it reads them again (from the local cache, most often). A conversation
//! still waiting after the metadata timeout gives up, and the request
//! answers 503 with `Retry-After`. A conversation whose documents are larger
//! than the whole budget takes all of it, and reads them alone.
//!
//! A waiting conversation so holds no document and no byte of the budget:
//! whoever holds bytes is reading, not waiting, and gives them back. Were a
//! share kept while its conversation waits for more, conversations could
//! wait for each other, or one for itself (#770).

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// The bytes one permit stands for.
const UNIT_BYTES: u64 = 1024;

/// The bytes of upstream documents all conversations of the instance hold
/// at once: see the module documentation. Clones share the budget.
#[derive(Debug, Clone)]
pub struct DocumentBudget {
    permits: Arc<Semaphore>,
    /// The permits there are.
    units: u32,
}

/// Bytes held in a [`DocumentBudget`], given back when dropped.
pub type Held = OwnedSemaphorePermit;

/// What one conversation holds of a [`DocumentBudget`], for all its documents
/// together; given back when dropped.
#[derive(Debug)]
pub struct Share {
    budget: DocumentBudget,
    held: Option<Held>,
    /// The bytes of the documents taken so far, the ones that found no room
    /// included.
    bytes: u64,
    /// A document found no room.
    short: bool,
}

impl Share {
    /// A share of `budget` holding nothing yet.
    pub fn new(budget: &DocumentBudget) -> Self {
        Share {
            budget: budget.clone(),
            held: None,
            bytes: 0,
            short: false,
        }
    }

    /// A share with room for `bytes` of documents, the whole budget at most,
    /// waiting up to `wait` for them to come free. `None` when they did not.
    /// The caller holds no other share meanwhile (see the module
    /// documentation).
    pub async fn with_room(budget: &DocumentBudget, bytes: u64, wait: Duration) -> Option<Self> {
        Some(Share {
            held: Some(budget.hold(bytes, wait).await?),
            ..Share::new(budget)
        })
    }

    /// Take a document of `bytes`: `true` when the share has room for it, or
    /// what it lacks is free now. After a `false` every document is refused,
    /// but still counted: [`Self::bytes`] is then what they all need.
    pub fn take(&mut self, bytes: u64) -> bool {
        self.bytes = self.bytes.saturating_add(bytes);
        if self.short {
            return false;
        }
        let held = self.held.as_ref().map_or(0, |held| held.num_permits());
        let lacking = (self.budget.units_of(self.bytes) as usize).saturating_sub(held);
        if lacking == 0 {
            return true;
        }
        match self.budget.try_hold(lacking as u64 * UNIT_BYTES) {
            Some(more) => match &mut self.held {
                Some(held) => held.merge(more),
                None => self.held = Some(more),
            },
            None => self.short = true,
        }
        !self.short
    }

    /// Whether the share holds nothing of the budget.
    pub fn is_empty(&self) -> bool {
        self.held.is_none()
    }

    /// The bytes of every document taken, refused ones included.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl DocumentBudget {
    /// A budget of `bytes` (at least one unit).
    pub fn new(bytes: u64) -> Self {
        let max = u32::try_from(Semaphore::MAX_PERMITS).unwrap_or(u32::MAX);
        let units = u32::try_from(bytes.div_ceil(UNIT_BYTES))
            .unwrap_or(u32::MAX)
            .clamp(1, max);
        DocumentBudget {
            permits: Arc::new(Semaphore::new(units as usize)),
            units,
        }
    }

    /// The whole budget, in bytes.
    pub fn bytes(&self) -> u64 {
        u64::from(self.units) * UNIT_BYTES
    }

    /// The permits `bytes` take: the whole budget at most.
    fn units_of(&self, bytes: u64) -> u32 {
        u32::try_from(bytes.div_ceil(UNIT_BYTES))
            .unwrap_or(u32::MAX)
            .clamp(1, self.units)
    }

    /// Hold `bytes` if they are free now.
    pub fn try_hold(&self, bytes: u64) -> Option<Held> {
        self.permits
            .clone()
            .try_acquire_many_owned(self.units_of(bytes))
            .ok()
    }

    /// Hold `bytes`, waiting up to `wait` for them to come free (first come,
    /// first served). `None` when they did not.
    pub async fn hold(&self, bytes: u64, wait: Duration) -> Option<Held> {
        let units = self.units_of(bytes);
        tokio::time::timeout(wait, self.permits.clone().acquire_many_owned(units))
            .await
            .ok()?
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn holds_bytes_until_they_are_given_back() {
        let budget = DocumentBudget::new(10 * UNIT_BYTES);
        assert_eq!(budget.bytes(), 10 * UNIT_BYTES);
        let first = budget.try_hold(6 * UNIT_BYTES).unwrap();
        // Clones share it.
        let shared = budget.clone();
        assert!(shared.try_hold(5 * UNIT_BYTES).is_none());
        let small = shared.try_hold(1).unwrap();
        let wait = Duration::from_millis(20);
        assert!(budget.hold(4 * UNIT_BYTES, wait).await.is_none());
        drop(small);
        let waiting = tokio::spawn({
            let budget = budget.clone();
            async move { budget.hold(8 * UNIT_BYTES, Duration::from_secs(5)).await }
        });
        tokio::task::yield_now().await;
        drop(first);
        assert!(waiting.await.unwrap().is_some());
    }

    /// #770: a share grows as documents are taken, and once one finds no room
    /// says what they all need, which it is then given at once.
    #[tokio::test]
    async fn a_share_counts_what_its_documents_need() {
        let budget = DocumentBudget::new(10 * UNIT_BYTES);
        let other = budget.try_hold(5 * UNIT_BYTES).unwrap();
        let mut share = Share::new(&budget);
        assert!(share.is_empty());
        assert!(share.take(4 * UNIT_BYTES));
        assert!(!share.take(3 * UNIT_BYTES));
        // Refused though it fits what is free: its conversation waits anyway.
        assert!(!share.take(UNIT_BYTES));
        assert_eq!(share.bytes(), 8 * UNIT_BYTES);
        let bytes = share.bytes();
        drop(share);
        assert!(budget.try_hold(5 * UNIT_BYTES).is_some());

        let wait = Duration::from_millis(20);
        assert!(Share::with_room(&budget, bytes, wait).await.is_none());
        drop(other);
        let mut share = Share::with_room(&budget, bytes, wait).await.unwrap();
        assert!(!share.is_empty());
        for size in [4, 3, 1] {
            assert!(share.take(size * UNIT_BYTES));
        }
        // Within the bytes it asked for, it took nothing more.
        assert!(budget.try_hold(2 * UNIT_BYTES).is_some());
        drop(share);
        assert!(budget.try_hold(10 * UNIT_BYTES).is_some());
    }

    #[tokio::test]
    async fn a_share_of_the_whole_budget_has_room_for_any_document() {
        let budget = DocumentBudget::new(4 * UNIT_BYTES);
        let wait = Duration::from_millis(20);
        let mut share = Share::with_room(&budget, 6 * UNIT_BYTES, wait)
            .await
            .unwrap();
        for _ in 0..3 {
            assert!(share.take(3 * UNIT_BYTES));
        }
        assert!(budget.try_hold(1).is_none());
    }

    #[test]
    fn a_document_larger_than_the_budget_takes_all_of_it() {
        let budget = DocumentBudget::new(4 * UNIT_BYTES);
        let all = budget.try_hold(100 * UNIT_BYTES).unwrap();
        assert!(budget.try_hold(1).is_none());
        drop(all);
        assert!(budget.try_hold(4 * UNIT_BYTES).is_some());
        // A budget of no bytes still reads one document at a time.
        assert_eq!(DocumentBudget::new(0).bytes(), UNIT_BYTES);
    }
}
