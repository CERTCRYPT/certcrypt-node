// Copyright © 2025-2026 CERTCRYPT, Inc., its affiliates or licensors. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Coalesced reads of an operation's state at the issuance service.
//!
//! Every member of a submission set has its own node-local operation id, but
//! all the accepted members of one set share ONE upstream operation. While that
//! operation is not terminal, each local `GET /v1/operations/{id}` asks the
//! issuance service for its current state. An issuer waiting on a thousand
//! members of one set would otherwise send a thousand identical reads on every
//! poll, and they all draw on the same per-credential rate budget upstream.
//!
//! Two rules cut that to one read per upstream operation per poll interval:
//!
//! - **Single flight.** While a read of an upstream operation is in progress,
//!   other local reads of the same operation wait for its answer instead of
//!   sending their own.
//! - **Short reuse.** A non-terminal answer (the operation is still in
//!   progress, the service has no view of it yet, or it asked the node to come
//!   back later with `429`/`503`) is reused for [`OPERATION_READ_TTL`]. The
//!   kept answer is always the newest one any reader of that operation has
//!   received, so a reader may see a state up to that long behind the service,
//!   never one older than what an earlier read returned.
//!
//! A terminal answer is never kept: the readers waiting on it receive it, and
//! each one then records its own member's terminal transition as before. A
//! failure other than `429`/`503` is likewise handed to the readers that were
//! waiting on it and then dropped, so the next read tries again.
//!
//! Entries are keyed by the authenticated issuer scope AND the upstream
//! operation id, so an answer obtained for one issuer is never served to
//! another. Within one scope the caller has already proven, on its own
//! request, that the local record it asks about belongs to it; the answer it
//! receives is the one the issuance service gave that same scope.
//!
//! Memory is bounded: an entry leaves when its answer is terminal, when its
//! reuse window passes, and the map never holds more than its configured
//! number of entries. Kept answers leave in the order they were stored, so
//! neither expiry nor making room walks the map: on average each costs
//! constant time per read however many operations are in progress. When the map is full of
//! reads still in flight, a new read goes straight upstream without
//! coalescing; when it returns, any read of the same operation started or kept
//! meanwhile is dropped, so a later reader asks again.
//!
//! An entry stands for one upstream operation, which every accepted member of
//! a submission set shares, so when sets carry many members the default bound
//! holds the operations of millions of members in progress. Only the operations read within the last
//! reuse window, plus the reads in flight, occupy it.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

use tokio::sync::watch;

use crate::upstream::UpstreamError;

/// How long a non-terminal upstream answer is reused.
pub const OPERATION_READ_TTL: Duration = Duration::from_secs(2);

/// Upper bound on the entries kept (answers being reused plus reads in flight).
pub const OPERATION_READ_MAX_ENTRIES: usize = 250_000;

/// One upstream answer, shared by every local read it serves.
pub type OperationRead = Arc<Result<Option<serde_json::Value>, UpstreamError>>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    scope: String,
    upstream_operation_id: String,
}

enum Entry {
    InFlight {
        leader: u64,
        answer: watch::Receiver<Option<OperationRead>>,
    },
    Ready {
        at: Instant,
        read: OperationRead,
    },
}

struct Inner {
    entries: HashMap<Key, Entry>,
    /// Kept answers in the order they were stored, which is also the order in
    /// which their reuse windows end. An item whose entry was since replaced
    /// or removed no longer matches it and is skipped when reached.
    kept: VecDeque<(Instant, Key)>,
    next_leader: u64,
}

impl Inner {
    /// Whether `key` still holds the answer stored at `at`.
    fn holds(&self, key: &Key, at: Instant) -> bool {
        matches!(self.entries.get(key), Some(Entry::Ready { at: a, .. }) if *a == at)
    }

    /// Keep `read` as the answer of `key`, stored now.
    fn keep(&mut self, key: &Key, read: &OperationRead, max_entries: usize) {
        let at = Instant::now();
        self.entries.insert(
            key.clone(),
            Entry::Ready {
                at,
                read: Arc::clone(read),
            },
        );
        self.kept.push_back((at, key.clone()));
        // Items left behind by entries removed before their window ended drain
        // as those windows end; this only bounds the queue if an operation's
        // answer is removed and kept again faster than that.
        if self.kept.len() > max_entries.saturating_mul(2) {
            let entries = &self.entries;
            self.kept.retain(
                |(at, k)| matches!(entries.get(k), Some(Entry::Ready { at: a, .. }) if a == at),
            );
        }
    }

    /// Drop the kept answers whose reuse window has passed.
    fn expire(&mut self, now: Instant, ttl: Duration) {
        while let Some((at, _)) = self.kept.front() {
            if now.duration_since(*at) < ttl {
                break;
            }
            let (at, key) = self.kept.pop_front().expect("front exists");
            if self.holds(&key, at) {
                self.entries.remove(&key);
            }
        }
    }

    /// Remove the oldest kept answer. False when every entry is a read in
    /// flight.
    fn evict_oldest(&mut self) -> bool {
        while let Some((at, key)) = self.kept.pop_front() {
            if self.holds(&key, at) {
                self.entries.remove(&key);
                return true;
            }
        }
        false
    }
}

/// Single-flight, short-lived reuse of upstream operation reads. See the
/// module documentation.
pub struct OperationReads {
    ttl: Duration,
    max_entries: usize,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for OperationReads {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperationReads")
            .field("ttl", &self.ttl)
            .field("max_entries", &self.max_entries)
            .field("entries", &self.len())
            .finish()
    }
}

impl Default for OperationReads {
    fn default() -> Self {
        Self::new(OPERATION_READ_TTL, OPERATION_READ_MAX_ENTRIES)
    }
}

enum Role {
    Wait(watch::Receiver<Option<OperationRead>>),
    Lead {
        leader: u64,
        tx: watch::Sender<Option<OperationRead>>,
        rx: watch::Receiver<Option<OperationRead>>,
    },
    Bypass,
}

impl OperationReads {
    pub fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries: max_entries.max(1),
            inner: Mutex::new(Inner {
                entries: HashMap::new(),
                kept: VecDeque::new(),
                next_leader: 0,
            }),
        }
    }

    /// Number of entries currently held (answers being reused plus reads in
    /// flight).
    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A panic while holding the lock leaves only cache entries behind,
        // never a half-applied invariant worth refusing service over.
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The upstream answer for `upstream_operation_id` as seen by `scope`.
    ///
    /// `fetch` performs the actual upstream request. It is called at most once
    /// per read that ends up leading, and runs in its own task: a local reader
    /// that disconnects does not cancel the read the others are waiting on.
    pub async fn read<F, Fut>(
        self: &Arc<Self>,
        scope: &str,
        upstream_operation_id: &str,
        fetch: F,
    ) -> OperationRead
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<Option<serde_json::Value>, UpstreamError>> + Send + 'static,
    {
        let key = Key {
            scope: scope.to_owned(),
            upstream_operation_id: upstream_operation_id.to_owned(),
        };
        loop {
            match self.role(&key) {
                Ok(read) => return read,
                Err(Role::Bypass) => {
                    let read: OperationRead = Arc::new(fetch().await);
                    self.settle_bypass(&key);
                    return read;
                }
                Err(Role::Wait(rx)) => {
                    if let Some(read) = wait(rx).await {
                        return read;
                    }
                    // The leading read ended without an answer; its entry is
                    // gone, so the next pass leads or joins a new one.
                }
                Err(Role::Lead { leader, tx, rx }) => {
                    let pending = fetch();
                    let reads = Arc::clone(self);
                    let task_key = key.clone();
                    tokio::spawn(async move {
                        let guard = LeaderGuard {
                            reads: Arc::clone(&reads),
                            key: task_key.clone(),
                            leader,
                        };
                        let read: OperationRead = Arc::new(pending.await);
                        reads.settle(&task_key, leader, &read);
                        let _ = tx.send(Some(read));
                        drop(guard);
                    });
                    if let Some(read) = wait(rx).await {
                        return read;
                    }
                }
            }
        }
    }

    /// Decide what this read does: return a reusable answer, wait for one in
    /// flight, lead a new upstream read, or bypass a full map.
    fn role(&self, key: &Key) -> Result<OperationRead, Role> {
        let mut inner = self.lock();
        let now = Instant::now();
        match inner.entries.get(key) {
            Some(Entry::Ready { at, read }) if now.duration_since(*at) < self.ttl => {
                return Ok(Arc::clone(read));
            }
            Some(Entry::InFlight { answer, .. }) => return Err(Role::Wait(answer.clone())),
            Some(Entry::Ready { .. }) => {
                inner.entries.remove(key);
            }
            None => {}
        }
        inner.expire(now, self.ttl);
        if inner.entries.len() >= self.max_entries && !inner.evict_oldest() {
            return Err(Role::Bypass);
        }
        let leader = inner.next_leader;
        inner.next_leader = inner.next_leader.wrapping_add(1);
        let (tx, rx) = watch::channel(None);
        inner.entries.insert(
            key.clone(),
            Entry::InFlight {
                leader,
                answer: rx.clone(),
            },
        );
        Err(Role::Lead { leader, tx, rx })
    }

    /// Replace the in-flight entry of `leader` with its answer when that answer
    /// may be reused, or remove it.
    fn settle(&self, key: &Key, leader: u64, read: &OperationRead) {
        let mut inner = self.lock();
        let ours = matches!(
            inner.entries.get(key),
            Some(Entry::InFlight { leader: l, .. }) if *l == leader
        );
        if !ours {
            return;
        }
        if reusable(read) {
            inner.keep(key, read, self.max_entries);
        } else {
            inner.entries.remove(key);
        }
    }
}

impl OperationReads {
    /// After a read that bypassed a full map: whatever another read stored
    /// or started for the same key meanwhile was sent after this one, and
    /// which of two overlapping reads saw the newer state upstream is unknown.
    /// Both are dropped, and the bypass answer is never kept, so no later
    /// reader is served a state older than one this read returned.
    fn settle_bypass(&self, key: &Key) {
        self.lock().entries.remove(key);
    }
}

/// Removes a leader's in-flight entry if its task ends without settling it,
/// so waiting readers retry instead of waiting on an answer that never comes.
struct LeaderGuard {
    reads: Arc<OperationReads>,
    key: Key,
    leader: u64,
}

impl Drop for LeaderGuard {
    fn drop(&mut self) {
        let mut inner = self.reads.lock();
        if matches!(
            inner.entries.get(&self.key),
            Some(Entry::InFlight { leader, .. }) if *leader == self.leader
        ) {
            inner.entries.remove(&self.key);
        }
    }
}

async fn wait(mut rx: watch::Receiver<Option<OperationRead>>) -> Option<OperationRead> {
    match rx.wait_for(Option::is_some).await {
        Ok(answer) => answer.clone(),
        Err(_) => None,
    }
}

/// Whether an answer may be reused within the window: a non-terminal state, no
/// view yet, or a request to come back later. A terminal state, a body without
/// a status, and every other failure are not.
fn reusable(read: &OperationRead) -> bool {
    match read.as_ref() {
        Ok(None) => true,
        Ok(Some(body)) => body
            .get("status")
            .and_then(|s| s.as_str())
            .is_some_and(|s| !crate::store::UPSTREAM_TERMINAL_STATUSES.contains(&s)),
        Err(UpstreamError::Status { status, .. }) => matches!(*status, 429 | 503),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    type Pending = std::pin::Pin<
        Box<dyn Future<Output = Result<Option<serde_json::Value>, UpstreamError>> + Send>,
    >;

    fn counted(
        calls: &Arc<AtomicUsize>,
        status: &'static str,
        delay: Duration,
    ) -> impl Fn() -> Pending {
        let calls = Arc::clone(calls);
        move || {
            let calls = Arc::clone(&calls);
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                Ok(Some(serde_json::json!({ "status": status })))
            })
        }
    }

    async fn fill_with_reads_in_flight(reads: &Arc<OperationReads>, ids: &[&str], delay: Duration) {
        let calls = Arc::new(AtomicUsize::new(0));
        for id in ids {
            let reads = Arc::clone(reads);
            let fetch = counted(&calls, "processing", delay);
            let id = id.to_string();
            tokio::spawn(async move { reads.read("scope-a", &id, fetch).await });
        }
        while reads.len() < ids.len() {
            tokio::task::yield_now().await;
        }
    }

    /// A read that bypasses a full map and returns a terminal state clears the
    /// non-terminal answer another read kept for the same operation meanwhile.
    #[tokio::test(start_paused = true)]
    async fn a_terminal_bypass_answer_clears_the_one_kept_meanwhile() {
        let reads = Arc::new(OperationReads::new(Duration::from_secs(60), 2));
        fill_with_reads_in_flight(&reads, &["OP-B", "OP-C"], Duration::from_millis(50)).await;
        let bypass_calls = Arc::new(AtomicUsize::new(0));
        let bypass = {
            let reads = Arc::clone(&reads);
            let fetch = counted(
                &bypass_calls,
                "independent_ready",
                Duration::from_millis(300),
            );
            tokio::spawn(async move { reads.read("scope-a", "OP-A", fetch).await })
        };
        while bypass_calls.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        // The two reads in flight settle; a new read of the same operation
        // now finds room, leads, and keeps a non-terminal answer.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let calls = Arc::new(AtomicUsize::new(0));
        reads
            .read(
                "scope-a",
                "OP-A",
                counted(&calls, "processing", Duration::ZERO),
            )
            .await;
        let read = bypass.await.expect("bypass read");
        assert_eq!(
            read.as_ref().as_ref().unwrap().as_ref().unwrap()["status"],
            "independent_ready"
        );
        // The kept "processing" is gone: the next read asks upstream again.
        reads
            .read(
                "scope-a",
                "OP-A",
                counted(&calls, "independent_ready", Duration::ZERO),
            )
            .await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    /// A non-terminal bypass answer is not kept either, and drops the one
    /// another read kept meanwhile: which of the two overlapping reads saw the
    /// newer state upstream is unknown, so the next reader asks again.
    #[tokio::test(start_paused = true)]
    async fn a_bypass_answer_drops_the_one_kept_meanwhile() {
        let reads = Arc::new(OperationReads::new(Duration::from_secs(60), 2));
        fill_with_reads_in_flight(&reads, &["OP-B", "OP-C"], Duration::from_millis(50)).await;
        let bypass_calls = Arc::new(AtomicUsize::new(0));
        let bypass = {
            let reads = Arc::clone(&reads);
            let fetch = counted(&bypass_calls, "processing", Duration::from_millis(300));
            tokio::spawn(async move { reads.read("scope-a", "OP-A", fetch).await })
        };
        while bypass_calls.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let calls = Arc::new(AtomicUsize::new(0));
        reads
            .read(
                "scope-a",
                "OP-A",
                counted(&calls, "anchoring", Duration::ZERO),
            )
            .await;
        bypass.await.expect("bypass read");
        let read = reads
            .read(
                "scope-a",
                "OP-A",
                counted(&calls, "anchoring", Duration::ZERO),
            )
            .await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            read.as_ref().as_ref().unwrap().as_ref().unwrap()["status"],
            "anchoring"
        );
    }

    /// A bypass answer also drops a read of the same operation started after
    /// it and still in flight. Readers already waiting on that read still
    /// receive its answer, a read started after the bypass returned asks
    /// upstream itself, and the dropped read's answer is not kept.
    #[tokio::test(start_paused = true)]
    async fn a_bypass_answer_drops_a_read_in_flight_without_failing_its_waiters() {
        let reads = Arc::new(OperationReads::new(Duration::from_secs(60), 2));
        fill_with_reads_in_flight(&reads, &["OP-B", "OP-C"], Duration::from_millis(50)).await;
        let bypass_calls = Arc::new(AtomicUsize::new(0));
        let bypass = {
            let reads = Arc::clone(&reads);
            let fetch = counted(&bypass_calls, "processing", Duration::from_millis(300));
            tokio::spawn(async move { reads.read("scope-a", "OP-A", fetch).await })
        };
        while bypass_calls.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        // The two reads in flight settle; a new read of the same operation
        // leads with a slow upstream request, and another reader joins it.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let led_calls = Arc::new(AtomicUsize::new(0));
        let leader = {
            let reads = Arc::clone(&reads);
            let fetch = counted(&led_calls, "processing", Duration::from_secs(1));
            tokio::spawn(async move { reads.read("scope-a", "OP-A", fetch).await })
        };
        while led_calls.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        let waiter_calls = Arc::new(AtomicUsize::new(0));
        let waiter = {
            let reads = Arc::clone(&reads);
            let fetch = counted(&waiter_calls, "processing", Duration::ZERO);
            tokio::spawn(async move { reads.read("scope-a", "OP-A", fetch).await })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
        bypass.await.expect("bypass read");
        // Started after the bypass returned: it does not join the dropped
        // read, it asks upstream and keeps its own answer.
        let after_calls = Arc::new(AtomicUsize::new(0));
        reads
            .read(
                "scope-a",
                "OP-A",
                counted(&after_calls, "anchoring", Duration::ZERO),
            )
            .await;
        assert_eq!(after_calls.load(Ordering::SeqCst), 1);
        let waited = waiter.await.expect("waiting read");
        leader.await.expect("leading read");
        assert_eq!(waiter_calls.load(Ordering::SeqCst), 0);
        assert_eq!(led_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            waited.as_ref().as_ref().unwrap().as_ref().unwrap()["status"],
            "processing"
        );
        // The dropped read settled without replacing the answer kept after it.
        let read = reads
            .read(
                "scope-a",
                "OP-A",
                counted(&after_calls, "anchoring", Duration::ZERO),
            )
            .await;
        assert_eq!(after_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            read.as_ref().as_ref().unwrap().as_ref().unwrap()["status"],
            "anchoring"
        );
    }

    /// An operation whose answer is kept again before its earlier window ends
    /// leaves stale items in the expiry queue; it is compacted so it never
    /// outgrows twice the bound, and the live answer keeps its own item.
    #[tokio::test(start_paused = true)]
    async fn the_expiry_queue_stays_bounded_when_answers_are_replaced() {
        let reads = Arc::new(OperationReads::new(Duration::from_secs(60), 4));
        let key = Key {
            scope: "scope-a".to_owned(),
            upstream_operation_id: "OP-A".to_owned(),
        };
        let read: OperationRead = Arc::new(Ok(Some(serde_json::json!({ "status": "processing" }))));
        for _ in 0..100 {
            {
                let mut inner = reads.lock();
                inner.keep(&key, &read, reads.max_entries);
                assert!(inner.kept.len() <= 2 * reads.max_entries + 1);
            }
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        assert_eq!(reads.len(), 1);
        let inner = reads.lock();
        assert!(inner.kept.iter().any(|(at, k)| inner.holds(k, *at)));
    }

    /// Expiry and making room cost, on average, the same however many
    /// operations are kept:
    /// a full map of many answers keeps taking new reads, the newest stay.
    #[tokio::test]
    async fn a_large_full_map_keeps_the_newest_answers() {
        let reads = Arc::new(OperationReads::new(Duration::from_secs(3600), 50_000));
        let calls = Arc::new(AtomicUsize::new(0));
        for i in 0..120_000 {
            reads
                .read(
                    "scope-a",
                    &format!("OP-{i}"),
                    counted(&calls, "processing", Duration::ZERO),
                )
                .await;
        }
        assert_eq!(reads.len(), 50_000);
        reads
            .read(
                "scope-a",
                "OP-119999",
                counted(&calls, "processing", Duration::ZERO),
            )
            .await;
        reads
            .read(
                "scope-a",
                "OP-70000",
                counted(&calls, "processing", Duration::ZERO),
            )
            .await;
        assert_eq!(calls.load(Ordering::SeqCst), 120_000);
        reads
            .read(
                "scope-a",
                "OP-69999",
                counted(&calls, "processing", Duration::ZERO),
            )
            .await;
        assert_eq!(calls.load(Ordering::SeqCst), 120_001);
    }

    /// Answers leave when their reuse window ends.
    #[tokio::test(start_paused = true)]
    async fn kept_answers_expire_after_their_window() {
        let reads = Arc::new(OperationReads::new(Duration::from_millis(50), 100));
        let calls = Arc::new(AtomicUsize::new(0));
        for i in 0..10 {
            reads
                .read(
                    "scope-a",
                    &format!("OP-{i}"),
                    counted(&calls, "processing", Duration::ZERO),
                )
                .await;
        }
        assert_eq!(reads.len(), 10);
        tokio::time::sleep(Duration::from_millis(80)).await;
        reads
            .read(
                "scope-a",
                "OP-new",
                counted(&calls, "processing", Duration::ZERO),
            )
            .await;
        assert_eq!(reads.len(), 1);
    }

    #[tokio::test]
    async fn concurrent_reads_of_one_upstream_operation_send_one_request() {
        let reads = Arc::new(OperationReads::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..50 {
            let reads = Arc::clone(&reads);
            let fetch = counted(&calls, "processing", Duration::from_millis(100));
            tasks.push(tokio::spawn(async move {
                reads.read("scope-a", "OP-1", fetch).await
            }));
        }
        for t in tasks {
            let read = t.await.unwrap();
            assert_eq!(
                read.as_ref().as_ref().unwrap().as_ref().unwrap()["status"],
                "processing"
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Within the window the answer is reused without a new request.
        reads
            .read(
                "scope-a",
                "OP-1",
                counted(&calls, "processing", Duration::ZERO),
            )
            .await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_non_terminal_answer_is_not_served_after_the_window() {
        let reads = Arc::new(OperationReads::new(Duration::from_millis(50), 100));
        let calls = Arc::new(AtomicUsize::new(0));
        reads
            .read(
                "scope-a",
                "OP-1",
                counted(&calls, "processing", Duration::ZERO),
            )
            .await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        let read = reads
            .read(
                "scope-a",
                "OP-1",
                counted(&calls, "settling", Duration::ZERO),
            )
            .await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            read.as_ref().as_ref().unwrap().as_ref().unwrap()["status"],
            "settling"
        );
    }

    #[tokio::test]
    async fn different_scopes_never_share_an_answer() {
        let reads = Arc::new(OperationReads::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let a = {
            let reads = Arc::clone(&reads);
            let fetch = counted(&calls, "processing", Duration::from_millis(100));
            tokio::spawn(async move { reads.read("scope-a", "OP-1", fetch).await })
        };
        let b = {
            let reads = Arc::clone(&reads);
            let fetch = counted(&calls, "processing", Duration::from_millis(100));
            tokio::spawn(async move { reads.read("scope-b", "OP-1", fetch).await })
        };
        a.await.unwrap();
        b.await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // And a later read in either scope reuses only its own scope's answer.
        reads
            .read(
                "scope-b",
                "OP-1",
                counted(&calls, "processing", Duration::ZERO),
            )
            .await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(reads.len(), 2);
    }

    #[tokio::test]
    async fn a_terminal_answer_reaches_its_waiters_and_is_not_kept() {
        let reads = Arc::new(OperationReads::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..10 {
            let reads = Arc::clone(&reads);
            let fetch = counted(&calls, "independent_ready", Duration::from_millis(100));
            tasks.push(tokio::spawn(async move {
                reads.read("scope-a", "OP-1", fetch).await
            }));
        }
        for t in tasks {
            let read = t.await.unwrap();
            assert_eq!(
                read.as_ref().as_ref().unwrap().as_ref().unwrap()["status"],
                "independent_ready"
            );
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(reads.is_empty(), "a terminal answer must not be kept");

        // The next read goes upstream again.
        reads
            .read(
                "scope-a",
                "OP-1",
                counted(&calls, "independent_ready", Duration::ZERO),
            )
            .await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_failure_is_shared_with_its_waiters_but_not_kept() {
        let reads = Arc::new(OperationReads::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let failing = |status: u16| {
            let calls = Arc::clone(&calls);
            move || {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err(UpstreamError::Status {
                        status,
                        body: String::new(),
                        retry_after: None,
                    })
                }
            }
        };
        reads.read("scope-a", "OP-1", failing(502)).await;
        reads.read("scope-a", "OP-1", failing(502)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2, "a 502 is not reused");

        // A rate-limit answer is reused within the window: polling harder
        // would only spend more of the same budget.
        reads.read("scope-a", "OP-2", failing(429)).await;
        reads.read("scope-a", "OP-2", failing(429)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn the_map_never_exceeds_its_bound() {
        let reads = Arc::new(OperationReads::new(Duration::from_secs(60), 3));
        let calls = Arc::new(AtomicUsize::new(0));
        for i in 0..10 {
            reads
                .read(
                    "scope-a",
                    &format!("OP-{i}"),
                    counted(&calls, "processing", Duration::ZERO),
                )
                .await;
            assert!(reads.len() <= 3);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 10);
        // The newest answers are the ones kept.
        reads
            .read(
                "scope-a",
                "OP-9",
                counted(&calls, "processing", Duration::ZERO),
            )
            .await;
        assert_eq!(calls.load(Ordering::SeqCst), 10);
    }

    #[tokio::test]
    async fn a_reader_that_goes_away_does_not_cancel_the_shared_read() {
        let reads = Arc::new(OperationReads::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let leader = {
            let reads = Arc::clone(&reads);
            let fetch = counted(&calls, "processing", Duration::from_millis(150));
            tokio::spawn(async move { reads.read("scope-a", "OP-1", fetch).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        let follower = {
            let reads = Arc::clone(&reads);
            let fetch = counted(&calls, "processing", Duration::from_millis(150));
            tokio::spawn(async move { reads.read("scope-a", "OP-1", fetch).await })
        };
        leader.abort();
        let read = follower.await.unwrap();
        assert!(read.as_ref().as_ref().unwrap().is_some());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
