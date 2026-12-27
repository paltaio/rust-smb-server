//! Reads of file data.

use std::io;
use std::ops::Range;
use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::oneshot;
use tokio::time::timeout_at;
use tracing::debug;

use crate::error::{SmbError, SmbResult};

use super::backend::Shared;
use super::data::{DataFile, disk_error, read_full_at};
use super::entry::{Base, Entry, State};
use super::error::S3Error;
use super::object::{ByteRange, ObjectHead};
use super::readahead::{Claim, Outcome, ReadAhead, Version, assemble, extent, span};
use super::retry::Retry;

enum Plan {
    Ready(Bytes),
    Base(BasePlan),
    Local(LocalPlan),
}

/// Local bytes are fixed before any gap is fetched from the base.
struct LocalPlan {
    file: Arc<DataFile>,
    key: String,
    head: Arc<ObjectHead>,
    data: Vec<u8>,
    gaps: Vec<Range<u64>>,
}

struct BasePlan {
    key: String,
    head: Arc<ObjectHead>,
    generation: u64,
    moved_to: Option<String>,
}

impl BasePlan {
    fn can_refresh(state: &State) -> SmbResult<()> {
        if state.own.is_some()
            || state
                .base
                .as_ref()
                .is_some_and(|base| base.self_copy.is_some())
        {
            return Err(SmbError::Io(io::Error::other(
                "the object changed after it was opened",
            )));
        }
        Ok(())
    }

    fn matches(&self, state: &State) -> bool {
        state.generation == self.generation
            && state.key == self.moved_to.as_deref().unwrap_or(&self.key)
            && state.local().is_none()
            && state
                .base
                .as_ref()
                .is_some_and(|base| base.key == self.key && Arc::ptr_eq(&base.head, &self.head))
    }
}

impl Plan {
    fn base(state: &State, offset: u64, len: u32) -> Self {
        let Some(base) = &state.base else {
            return Self::Ready(Bytes::new());
        };
        if len == 0 || offset >= base.head.size {
            return Self::Ready(Bytes::new());
        }
        Self::Base(BasePlan {
            moved_to: (state.key != base.key).then(|| state.key.clone()),
            key: base.key.clone(),
            head: Arc::clone(&base.head),
            generation: state.generation,
        })
    }
}

impl Entry {
    async fn plan(self: &Arc<Self>, offset: u64, len: u32) -> SmbResult<Plan> {
        {
            let state = self.state();
            if state.local().is_none() {
                return Ok(Plan::base(&state, offset, len));
            }
        }
        let entry = Arc::clone(self);
        tokio::task::spawn_blocking(move || entry.snapshot(offset, len))
            .await
            .map_err(|e| SmbError::Io(io::Error::other(e)))?
    }

    fn snapshot(&self, offset: u64, len: u32) -> SmbResult<Plan> {
        // A write can change both the ranges and their bytes. Hold the same
        // lock across both, but release the state lock before disk I/O.
        let _io = self.lock_io();
        let state = self.state();
        let Some(local) = state.local() else {
            return Ok(Plan::base(&state, offset, len));
        };
        if len == 0 || offset >= local.len {
            return Ok(Plan::Ready(Bytes::new()));
        }
        let end = offset.saturating_add(u64::from(len)).min(local.len);
        let pieces = local.present.segments(offset..end);
        let file = Arc::clone(&local.file);
        let base = state
            .base
            .as_ref()
            .map(|b| (b.key.clone(), Arc::clone(&b.head)));
        drop(state);

        let mut data = vec![0; (end - offset) as usize];
        let mut gaps = Vec::new();
        let mut disk = None;
        for (range, present) in pieces {
            if !present {
                gaps.push(range);
                continue;
            }
            let disk = match &disk {
                Some(open) => open,
                None => disk.insert(file.file().map_err(disk_error)?),
            };
            let buf = &mut data[(range.start - offset) as usize..(range.end - offset) as usize];
            if read_full_at(disk, buf, range.start).map_err(disk_error)? != buf.len() {
                return Err(disk_error(io::ErrorKind::UnexpectedEof.into()));
            }
        }
        let Some((key, head)) = base.filter(|_| !gaps.is_empty()) else {
            return Ok(Plan::Ready(Bytes::from(data)));
        };
        Ok(Plan::Local(LocalPlan {
            file,
            key,
            head,
            data,
            gaps,
        }))
    }

    /// A sync can replace the base and clear the local data while HEAD is in flight.
    fn follow_head(
        &self,
        ahead: &Arc<ReadAhead>,
        plan: BasePlan,
        reply: Result<Arc<ObjectHead>, S3Error>,
    ) -> SmbResult<()> {
        let _io = self.lock_io();
        let mut state = self.state();
        if !plan.matches(&state) {
            return Ok(());
        }
        BasePlan::can_refresh(&state)?;
        let head = reply.map_err(S3Error::into_smb_error)?;
        if state.key == plan.key {
            state.prior = Some(head.etag.clone()).filter(|etag| !etag.is_empty());
        }
        // Pin the new base before dropping the old pin to keep in-flight
        // chunks when the version stays the same.
        state.base = Some(Base::new(ahead, plan.key, head, true));
        Ok(())
    }

    /// Reads up to `len` bytes at `offset`. The bytes of local data come from
    /// its file, and the others from the object of the base, all of one
    /// version.
    ///
    /// A read that finds the object of the base changed or gone looks at the
    /// entry again. If the entry is planned another way by now, as when a job
    /// copied the object to the key of the entry and deleted the old key, or
    /// stored the local data over the base, the read starts again from the new
    /// plan, once. Otherwise, without local data, it drops the chunks kept of
    /// the object, asks the store for the object as it is, and reads again
    /// from that, once. With local data, the base changing fails the read: the
    /// bytes of the entry are not those of the new object.
    pub(super) async fn read(
        self: &Arc<Self>,
        shared: &Shared,
        offset: u64,
        len: u32,
    ) -> SmbResult<Bytes> {
        let retry = shared.retry();
        let (mut replanned, mut refreshed) = (false, false);
        loop {
            let plan = match self.plan(offset, len).await? {
                Plan::Ready(data) => return Ok(data),
                Plan::Local(mut local) => {
                    if local.fill(shared, offset, &retry).await? {
                        return Ok(Bytes::from(local.data));
                    }
                    shared.forget_file(&local.key);
                    if replanned || local.matches(&self.state()) {
                        return Err(SmbError::Io(io::Error::other(
                            "the object changed after it was opened",
                        )));
                    }
                    debug!("the object under an entry moved while it was read");
                    replanned = true;
                    continue;
                }
                Plan::Base(plan) => plan,
            };
            let error = match shared
                .fetch_version(&plan.key, &plan.head, offset, len, &retry)
                .await
            {
                Fetched::Data(data) => return Ok(data),
                Fetched::Failed(e) => return Err(e),
                Fetched::Changed(error) => error,
            };
            if !replanned && !plan.matches(&self.state()) {
                debug!("the object under an entry moved while it was read");
                shared.forget_file(&plan.key);
                replanned = true;
                continue;
            }
            if refreshed {
                shared.forget_file(&plan.key);
                return Err(error.into_smb_error());
            }
            debug!("an object changed after it was opened");
            shared.forget_file(&plan.key);
            BasePlan::can_refresh(&self.state())?;
            let reply = shared
                .client
                .head_object(&plan.key, retry.clone())
                .await
                .map(Arc::new);
            let entry = Arc::clone(self);
            #[cfg(test)]
            if let Some(cache) = &shared.local {
                cache.hooks.refreshed.notify_one();
            }
            let ahead = Arc::clone(&shared.ahead);
            tokio::task::spawn_blocking(move || entry.follow_head(&ahead, plan, reply))
                .await
                .map_err(|e| SmbError::Io(io::Error::other(e)))??;
            refreshed = true;
        }
    }
}

impl LocalPlan {
    fn matches(&self, state: &State) -> bool {
        state
            .local()
            .is_some_and(|local| Arc::ptr_eq(&local.file, &self.file))
            && state
                .base
                .as_ref()
                .is_some_and(|base| base.key == self.key && base.head.same_object(&self.head))
    }

    /// Returns false if the base changed while fetching the gaps.
    async fn fill(&mut self, shared: &Shared, offset: u64, retry: &Retry) -> SmbResult<bool> {
        for gap in &self.gaps {
            let len = u32::try_from(gap.end - gap.start).map_err(|_| SmbError::InvalidParameter)?;
            match shared
                .fetch_version(&self.key, &self.head, gap.start, len, retry)
                .await
            {
                Fetched::Data(data) => {
                    // Any part of the gap beyond the base stays zero.
                    let start = (gap.start - offset) as usize;
                    self.data[start..start + data.len()].copy_from_slice(&data);
                }
                Fetched::Failed(e) => return Err(e),
                Fetched::Changed(_) => return Ok(false),
            }
        }
        Ok(true)
    }
}

/// How a read of one version of an object ended.
enum Fetched {
    Data(Bytes),
    /// The object is not that version any more: it has another ETag or is
    /// gone. The chunks kept of the version are dropped.
    Changed(S3Error),
    Failed(SmbError),
}

/// Whether `error` says the object is not the version that was read: another
/// ETag, or no object.
fn is_changed(error: &S3Error) -> bool {
    error.is_precondition_failed() || error.is_no_such_key()
}

/// The error for an answer that is not about the version asked for.
fn changed() -> S3Error {
    S3Error::status(412, Some("PreconditionFailed"), None)
}

impl Shared {
    /// Up to `len` bytes at `offset` of the version of the object at `key`
    /// that `head` describes. A read of an object without an ETag that finds
    /// it changed ends as `Failed`, not `Changed`.
    async fn fetch_version(
        &self,
        key: &str,
        head: &ObjectHead,
        offset: u64,
        len: u32,
        retry: &Retry,
    ) -> Fetched {
        let Some(version) = Version::of(key, head) else {
            return match self.read_unversioned(key, head, offset, len, retry).await {
                Ok(data) => Fetched::Data(data),
                Err(e) => Fetched::Failed(e),
            };
        };
        match self.read_chunked(&version, offset, len, retry).await {
            Ok(data) => Fetched::Data(data),
            Err(error) if is_changed(&error) => {
                self.ahead.drop_version(&version);
                Fetched::Changed(error)
            }
            Err(error) => Fetched::Failed(error.into_smb_error()),
        }
    }

    /// The bytes `offset..offset + len` of the object at `version`, as far as
    /// it reaches. They come from its chunks. Each chunk not kept is requested
    /// with an `If-Match` for the ETag, and an object with another one fails
    /// the read as a failed precondition.
    async fn read_chunked(
        &self,
        version: &Version,
        offset: u64,
        len: u32,
        retry: &Retry,
    ) -> Result<Bytes, S3Error> {
        let size = version.size;
        if len == 0 || offset >= size {
            return Ok(Bytes::new());
        }
        let end = offset.saturating_add(u64::from(len)).min(size);
        let mut parts = Vec::new();
        for index in span(self.read_chunk, offset, end) {
            parts.push(self.chunk(version, index, retry).await?);
        }
        Ok(assemble(self.read_chunk, offset, end, &parts))
    }

    /// The chunk `index` of the object at `version`: kept, brought by another
    /// reader, or requested.
    async fn chunk(&self, version: &Version, index: u64, retry: &Retry) -> Result<Bytes, S3Error> {
        let (start, len) = extent(self.read_chunk, index, version.size);
        loop {
            match self.ahead.claim(version, index) {
                Claim::Held(data) => return Ok(data),
                Claim::Wait(done) => {
                    if let Some(outcome) = wait(done, retry).await? {
                        return outcome;
                    }
                }
                Claim::Fetch(fetch) => {
                    let outcome = self.fetch(version, start, len, retry).await;
                    fetch.finish(outcome.clone());
                    return outcome;
                }
            }
        }
    }

    async fn fetch(&self, version: &Version, start: u64, len: u64, retry: &Retry) -> Outcome {
        let range = ByteRange::new(start, len)?;
        let object = self
            .client
            .get_object(&version.key, range, Some(&version.etag), retry.clone())
            .await?;
        if object.data.len() as u64 != len {
            return Err(changed());
        }
        Ok(object.data)
    }

    /// Up to `len` bytes at `offset` of an object without an ETag, which
    /// `head` describes. Nothing ties a read to a version of such an object,
    /// and no chunk is kept: the bytes are requested as asked for, and a read
    /// fails if the answer has another size or modification time, or an ETag.
    async fn read_unversioned(
        &self,
        key: &str,
        head: &ObjectHead,
        offset: u64,
        len: u32,
        retry: &Retry,
    ) -> SmbResult<Bytes> {
        if len == 0 || offset >= head.size {
            return Ok(Bytes::new());
        }
        let range = ByteRange::new(offset, u64::from(len).min(head.size - offset))
            .map_err(S3Error::into_smb_error)?;
        match self
            .client
            .get_object(key, range, None, retry.clone())
            .await
        {
            Ok(object) if same_version(&object.head, head) => Ok(object.data),
            Ok(_) => {
                debug!("an object without an ETag changed after it was opened");
                self.forget_file(key);
                Err(SmbError::Io(io::Error::other(
                    "the object changed after it was opened",
                )))
            }
            Err(e) => {
                if is_changed(&e) {
                    self.forget_file(key);
                }
                Err(e.into_smb_error())
            }
        }
    }
}

/// The outcome of the fetch another reader makes, or `None` if that reader
/// gave up, ran out of time, or failed in a way trying again can fix. Fails
/// when `retry` runs out of time first.
async fn wait(done: oneshot::Receiver<Outcome>, retry: &Retry) -> Result<Option<Outcome>, S3Error> {
    let outcome = match retry.deadline() {
        Some(deadline) => timeout_at(deadline, done)
            .await
            .map_err(|_| S3Error::DeadlineExceeded)?,
        None => done.await,
    };
    Ok(outcome.ok())
}

/// Whether the object a GET returned is the one that was opened, going by its
/// size, modification time and ETag.
pub(super) fn same_version(got: &ObjectHead, opened: &ObjectHead) -> bool {
    got.size == opened.size && got.last_modified == opened.last_modified && got.etag == opened.etag
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn base_plan(entry: &Entry) -> BasePlan {
        let Plan::Base(plan) = Plan::base(&entry.state(), 0, 1) else {
            panic!("expected a base read");
        };
        plan
    }

    #[test]
    fn a_read_refresh_updates_only_the_etag_of_the_target_key() {
        let ahead = Arc::new(ReadAhead::new());
        let mut state = State::new("file".to_owned(), false);
        state.base = Some(Base::at("file"));
        state.prior = Some("\"e\"".to_owned());
        let entry = Entry::from_state(state);
        let refresh = |etag: &str| {
            let mut head = Base::at("file").head;
            Arc::make_mut(&mut head).etag = etag.to_owned();
            entry
                .follow_head(&ahead, base_plan(&entry), Ok(head))
                .unwrap();
        };
        refresh("\"new\"");
        assert_eq!(entry.state().prior.as_deref(), Some("\"new\""));
        refresh("");
        assert_eq!(entry.state().prior, None);
        entry.state().key = "moved".to_owned();
        refresh("\"source\"");
        assert_eq!(entry.state().prior, None);
    }

    #[test]
    fn a_late_refresh_keeps_newer_metadata_even_when_the_etag_matches() {
        let ahead = Arc::new(ReadAhead::new());
        let mut state = State::new("file".to_owned(), false);
        state.base = Some(Base::at("file"));
        let entry = Entry::from_state(state);
        let pending = base_plan(&entry);
        let old = Arc::clone(&pending.head);
        let mut newer = (*old).clone();
        newer.last_modified += Duration::from_secs(1);
        let modified = newer.last_modified;
        entry
            .follow_head(&ahead, base_plan(&entry), Ok(Arc::new(newer)))
            .unwrap();
        entry.follow_head(&ahead, pending, Ok(old)).unwrap();
        assert_eq!(base_plan(&entry).head.last_modified, modified);
    }

    #[tokio::test(start_paused = true)]
    async fn a_waiter_stops_at_its_own_deadline() {
        let (_fetcher, done) = oneshot::channel::<Outcome>();
        let retry = Retry::within(Duration::from_secs(5));
        let started = tokio::time::Instant::now();
        let outcome = wait(done, &retry).await;
        assert!(matches!(outcome, Err(S3Error::DeadlineExceeded)));
        assert_eq!(started.elapsed(), Duration::from_secs(5));
    }

    #[tokio::test(start_paused = true)]
    async fn a_waiter_gets_the_outcome_or_learns_the_fetcher_gave_up() {
        let retry = Retry::within(Duration::from_secs(5));
        let (fetcher, done) = oneshot::channel::<Outcome>();
        let _ = fetcher.send(Ok(Bytes::from_static(b"abc")));
        assert_eq!(wait(done, &retry).await.unwrap().unwrap().unwrap(), "abc");
        let (fetcher, done) = oneshot::channel::<Outcome>();
        drop(fetcher);
        assert!(wait(done, &retry).await.unwrap().is_none());
    }
}
