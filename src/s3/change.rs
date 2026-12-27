//! Changes to the files and directories of a writable backend.
//!
//! Each change runs as one task on a blocking thread, so a request that is
//! dropped halfway leaves nothing half done. The task takes the `io` and
//! `seal` locks of the entry that protect what it changes, in that order, and
//! keeps them until the data file or the record is whole again. A change to an
//! entry that left the overlay fails.

use std::fs::File;
use std::io;
use std::sync::{Arc, MutexGuard};
use std::time::SystemTime;

use tokio::task::spawn_blocking;
use tracing::{debug, warn};

use crate::backend::{FileTimes, VALID_SET_ATTRIBUTES};
use crate::error::{SmbError, SmbResult};
use crate::utils::now_filetime;

use super::backend::Shared;
use super::cache::Known;
use super::cachedir::{CacheDir, allocated};
use super::data::{DataFile, disk_error};
use super::entry::{Base, Entry, Local, Own, RecordUpdate, Sealed, State};
use super::error::S3Error;
use super::keys::{RowKind, dir_prefix};
use super::object::{Metadata, ObjectHead};
use super::outcome;
use super::overlay::{Held, TombsHeld};
use super::parts::MAX_OBJECT_SIZE;
use super::payload::Payload;
use super::ranges::RangeSet;
use super::record::{EntryRecord, LocalRecord, RecordId};
use super::retry::Retry;
use super::tombs::Variant;
use super::unlink::drop_superseded;

/// Runs `work` on a blocking thread, for `held`: the entry stays in the
/// overlay until it is done, even if the request that asked for it is
/// dropped.
async fn blocking<T: Send + 'static>(
    shared: &Arc<Shared>,
    held: &Held,
    work: impl FnOnce(&Shared, &Arc<Entry>) -> SmbResult<T> + Send + 'static,
) -> SmbResult<T> {
    let (shared, task) = (Arc::clone(shared), held.another());
    spawn_blocking(move || work(&shared, &task.entry))
        .await
        .map_err(|e| SmbError::Io(io::Error::other(e)))?
}

/// Runs `apply` on the state of the entry if the entry is still in the
/// overlay. If it is not, the record just written for it, `record`, is
/// removed.
fn commit<T>(
    shared: &Shared,
    entry: &Entry,
    record: Option<&RecordId>,
    tombs: TombsHeld<'_>,
    apply: impl FnOnce(&mut State) -> T,
) -> SmbResult<T> {
    let mut state = entry.state();
    match state.attached() {
        Ok(()) => Ok(apply(&mut state)),
        Err(e) => {
            drop(state);
            if let Some(id) = record {
                let guard;
                let tombs = match tombs {
                    Some(held) => held,
                    None => {
                        guard = shared.overlay.lock_tombs();
                        &guard
                    }
                };
                let _ = shared.overlay.remove_record(tombs, shared.local()?, id);
            }
            Err(e)
        }
    }
}

/// [`commit`] for a change that may have written `record`. If it did, the
/// state also notes the record, and the overlay counts the source of the entry
/// again and drops the key of the entry from the keys to delete. A caller that
/// holds the lock of the keys to delete passes it as `tombs`.
fn commit_record(
    shared: &Shared,
    entry: &Arc<Entry>,
    record: Option<&EntryRecord>,
    tombs: TombsHeld<'_>,
    apply: impl FnOnce(&mut State),
) -> SmbResult<()> {
    commit(
        shared,
        entry,
        record.map(|record| &record.id),
        tombs,
        |state| {
            apply(state);
            if let Some(record) = record {
                state.set_recorded(record);
            }
        },
    )?;
    if record.is_some() {
        recount_source(shared, entry);
        superseded(shared, entry, tombs);
    }
    Ok(())
}

fn check_size(size: u64) -> SmbResult<()> {
    if size > MAX_OBJECT_SIZE {
        return Err(SmbError::DiskFull);
    }
    Ok(())
}

/// Writes `data` at `offset`, making the local data of the entry if it has
/// none. Bytes between the end of the file and `offset` read as zeros.
pub(super) async fn write(
    shared: &Arc<Shared>,
    held: &Held,
    offset: u64,
    data: Vec<u8>,
) -> SmbResult<u32> {
    if held.entry.is_dir() {
        return Err(SmbError::IsDirectory);
    }
    let end = offset
        .checked_add(data.len() as u64)
        .ok_or(SmbError::DiskFull)?;
    check_size(end)?;
    let len = u32::try_from(data.len()).map_err(|_| SmbError::InvalidParameter)?;
    if len == 0 {
        return Ok(0);
    }
    blocking(shared, held, move |shared, entry| {
        write_data(shared, entry, offset, end, &data)
    })
    .await?;
    Ok(len)
}

fn write_data(shared: &Shared, entry: &Entry, offset: u64, end: u64, data: &[u8]) -> SmbResult<()> {
    let cache = shared.local()?;
    let _io = entry.lock_io();
    let _change = shared.overlay.first_change(entry)?;
    let local = ensure_local(cache, entry, None, end)?;
    let file = &local.file;
    if let Err(e) = cache.write_data(file, data, offset) {
        // Part of the bytes may be in the file. The next flush has to sync
        // them, and a file the write made longer is cut back.
        let mut state = entry.state();
        state.bump();
        let len = state.local().map(|local| local.len);
        drop(state);
        if let Some(len) = len.filter(|&len| end > len) {
            let _ = file.set_len(len);
        }
        return Err(disk_error(e));
    }
    let now = now_filetime();
    commit(shared, entry, None, None, |state| {
        if let Some(local) = state.local_mut() {
            if offset > local.len {
                local.present.insert(local.len..offset);
            }
            local.present.insert(offset..end);
            local.len = local.len.max(end);
        }
        state.wrote(shared.built, now);
    })
}

/// The io lock stays held until the final size and allocation are known,
/// including when a write fails after allocating some of its blocks.
pub(super) struct LocalFile<'a> {
    cache: &'a CacheDir,
    data: Arc<DataFile>,
    file: Arc<File>,
    entry: &'a Entry,
}

impl Drop for LocalFile<'_> {
    fn drop(&mut self) {
        let Some((len, present)) = self
            .entry
            .state()
            .local()
            .map(|local| (local.len, local.present.bytes()))
        else {
            return;
        };
        self.cache
            .account(&self.data.claim, &self.file, len, present);
    }
}

/// The data file of the entry, made if the entry has none: `len` bytes long
/// with none of them present, or as long as the entry. The caller holds the
/// `io` lock.
pub(super) fn ensure_local<'a>(
    cache: &'a CacheDir,
    entry: &'a Entry,
    len: Option<u64>,
    end: u64,
) -> SmbResult<LocalFile<'a>> {
    let (id, len) = {
        let mut state = entry.state();
        if entry.is_dir() {
            return Err(SmbError::IsDirectory);
        }
        state.editable()?;
        if len.is_none() {
            check_size(state.size())?;
        }
        if let Some(local) = state.local() {
            let data = Arc::clone(&local.file);
            let size = local.len;
            let present = local.present.bytes();
            drop(state);
            let file = data.file().map_err(disk_error)?;
            if end > size || (data.claim.blocked() && len.is_none()) {
                cache
                    .admit(
                        &data.claim,
                        end.max(size),
                        allocated(&file, present).map_err(disk_error)?,
                    )
                    .map_err(disk_error)?;
            }
            return Ok(LocalFile {
                cache,
                data,
                file,
                entry,
            });
        }
        let len = len.unwrap_or_else(|| state.size());
        (state.id().map_err(SmbError::Io)?, len)
    };
    let data = Arc::new(
        cache
            .create_for(&id, len, end.max(len))
            .map_err(disk_error)?,
    );
    let file = data.file().map_err(disk_error)?;
    let mut state = entry.state();
    if let Err(e) = state.attached() {
        drop(state);
        let _ = cache.remove_data(&id);
        return Err(e);
    }
    state.set_local(Local {
        file: Arc::clone(&data),
        len,
        present: RangeSet::new(),
    });
    Ok(LocalFile {
        cache,
        data,
        file,
        entry,
    })
}

/// Sets the length of the file to `len`. Bytes added read as zeros.
pub(super) async fn truncate(shared: &Arc<Shared>, held: &Held, len: u64) -> SmbResult<()> {
    check_size(len)?;
    blocking(shared, held, move |shared, entry| {
        set_len(shared, entry, len, false)
    })
    .await
}

/// Empties the file, as an open that overwrites it does.
pub(super) async fn overwrite(shared: &Arc<Shared>, held: &Held) -> SmbResult<()> {
    blocking(shared, held, |shared, entry| {
        set_len(shared, entry, 0, true)
    })
    .await
}

/// Sets the length of the file to `new_len`. With `force`, a file already
/// `new_len` long still counts as written: its write and change times move.
fn set_len(shared: &Shared, entry: &Arc<Entry>, new_len: u64, force: bool) -> SmbResult<()> {
    let cache = shared.local()?;
    let _io = entry.lock_io();
    let old_len = {
        let state = entry.state();
        state.editable()?;
        state.size()
    };
    if new_len == old_len && !force {
        return Ok(());
    }
    let now = now_filetime();
    let _change = shared.overlay.first_change(entry)?;
    // The bytes that stay are those of the base.
    let held = ensure_local(cache, entry, Some(new_len.min(old_len)), new_len)?;
    let file = &held.file;

    if new_len >= old_len {
        if new_len > old_len {
            file.set_len(new_len).map_err(disk_error)?;
        }
        return commit(shared, entry, None, None, |state| {
            if let Some(local) = state.local_mut().filter(|_| new_len > old_len) {
                local.len = new_len;
                local.present.insert(old_len..new_len);
            }
            state.wrote(shared.built, now);
        });
    }

    // The file shrinks. A record that claims bytes past the new length is
    // replaced first, so no record claims bytes that are gone.
    let _seal = entry.lock_seal();
    let sealed_len = entry.state().sealed().map(|sealed| sealed.len);
    let mut replaced = None;
    if sealed_len.is_some_and(|len| new_len < len) {
        let record = {
            let mut state = entry.state();
            state.attached()?;
            let mut record =
                Entry::record(&mut state, &shared.prefix, shared.built).map_err(SmbError::Io)?;
            let mut present = state
                .local()
                .map(|local| local.present.clone())
                .unwrap_or_default();
            present.truncate(new_len);
            if present.covers(new_len)
                && let Some(base) = &mut record.base
            {
                base.self_copy = None;
            }
            record.local = Some(LocalRecord {
                len: new_len,
                present,
            });
            record.generation = state.generation + 1;
            record.times[2] = now;
            record.times[3] = now;
            record.meta_pending = true;
            record
        };
        file.sync_all().map_err(disk_error)?;
        write_record(cache, &record)?;
        replaced = Some(record);
    }
    file.set_len(new_len).map_err(disk_error)?;
    commit_record(shared, entry, replaced.as_ref(), None, |state| {
        if let Some(local) = state.local_mut() {
            local.len = new_len;
            local.present.truncate(new_len);
        }
        state.wrote(shared.built, now);
        if let Some(record) = &replaced {
            state.set_sealed(Sealed {
                generation: record.generation,
                len: new_len,
            });
        }
    })?;
    if held.data.claim.blocked() {
        let present = entry
            .state()
            .local()
            .map_or(0, |local| local.present.bytes());
        let _ = cache.admit(
            &held.data.claim,
            new_len,
            allocated(file, present).unwrap_or(0),
        );
    }
    drop(held);
    cache.restore_reserve();
    Ok(())
}

fn write_record(cache: &CacheDir, record: &EntryRecord) -> SmbResult<()> {
    cache
        .write_record(&record.id, &record.encode())
        .map_err(disk_error)
}

/// Makes the local data of the entry durable and records it. An entry
/// without local data has nothing to do.
pub(super) async fn flush(shared: &Arc<Shared>, held: &Held) -> SmbResult<()> {
    if held.entry.state().local().is_none() {
        return Ok(());
    }
    blocking(shared, held, |shared, entry| seal(shared, entry, false)).await
}

/// Opens the data file of the file `held`, if it has one that is not open yet,
/// for the handle that has just opened it: the descriptor stays open until the
/// last handle on the entry closes. The open does not take the `io` lock, so it
/// does not wait for the save of a closed file, which holds the lock through
/// its sync. A file that cannot be opened, because it was unlinked or stored
/// first, is left to the next use, which reports the error.
pub(super) async fn open_data(shared: &Arc<Shared>, held: &Held) {
    if held
        .entry
        .state()
        .local()
        .is_none_or(|local| local.file.is_open())
    {
        return;
    }
    let opened = blocking(shared, held, |_, entry| {
        let data = entry.state().local().map(|local| Arc::clone(&local.file));
        data.map_or(Ok(()), |data| data.file().map(drop).map_err(disk_error))
    })
    .await;
    if let Err(e) = opened {
        debug!(error = %e, "the data file of an open file could not be opened");
    }
}

/// Ends the hold of a handle that closes. If it was the last handle open on a
/// file whose local data no record covers, a task of its own makes the data
/// durable and records it, as a flush does; the close does not wait for it. The
/// task holds the backend state, so the cache directory stays locked until it
/// ends.
pub(super) fn close_file(shared: &Arc<Shared>, held: Held) {
    let seals = {
        let mut state = held.entry.state();
        state.closed();
        state.open == 0 && !state.detached && state.unsealed()
    };
    if !seals {
        return;
    }
    let (shared, save) = (Arc::clone(shared), shared.jobs.begin_save());
    tokio::spawn(async move {
        #[cfg(test)]
        super::jobs::pause(&shared.jobs.pause_close).await;
        let sealed = {
            let _slot = shared.jobs.save_slots.acquire().await;
            blocking(&shared, &held, seal_closed).await
        };
        if let Err(e) = sealed {
            let path = held.entry.state().path(&shared.prefix);
            warn!(error = %e, path = %path, "the data of a closed file could not be saved in the cache directory");
        }
        // The cache directory stays locked while the backend state lives: let
        // go of it before the worker is told the task is over.
        drop(held);
        drop(shared);
        drop(save);
    });
}

/// [`seal`] for the task of a closed file. It takes the `io` lock too, so no
/// write is under way.
fn seal_closed(shared: &Shared, entry: &Arc<Entry>) -> SmbResult<()> {
    let _io = entry.lock_io();
    let _seal = entry.lock_seal();
    match seal_held(shared, entry, false) {
        // A file that left the overlay has nothing to record.
        Err(SmbError::AccessDenied) => Ok(()),
        sealed => sealed,
    }
}

/// Writes the record of the entry once the data it claims is on disk. The
/// record says what the entry held when this started, so it never claims a
/// byte the data file did not have by then. The first record of an entry
/// also syncs, on Unix hosts, the directory of the data files.
///
/// A record sealed at the current generation is not written again unless
/// `force`.
pub(super) fn seal(shared: &Shared, entry: &Arc<Entry>, force: bool) -> SmbResult<()> {
    let _seal = entry.lock_seal();
    seal_held(shared, entry, force)
}

/// [`seal`] for a caller that holds the `seal` lock of the entry.
pub(super) fn seal_held(shared: &Shared, entry: &Arc<Entry>, force: bool) -> SmbResult<()> {
    seal_with(shared, entry, force, None, None, |_| {})
}

/// [`seal_held`] that also makes `gone`, when given, the keys the entry owns to
/// delete: the record says so, and the entry takes it in once the record is
/// written. A caller that holds the lock of the keys to delete passes it as
/// `tombs`.
fn seal_with(
    shared: &Shared,
    entry: &Arc<Entry>,
    force: bool,
    gone: Option<Vec<String>>,
    tombs: TombsHeld<'_>,
    prepare: impl FnOnce(&mut EntryRecord),
) -> SmbResult<()> {
    let cache = shared.local()?;
    let (data, mut record, first) = {
        let mut state = entry.state();
        state.attached()?;
        let Some(local) = state.local() else {
            return Ok(());
        };
        let data = Arc::clone(&local.file);
        let sealed = state.sealed();
        if !force && sealed.is_some_and(|sealed| sealed.generation == state.generation) {
            return Ok(());
        }
        let record =
            Entry::record(&mut state, &shared.prefix, shared.built).map_err(SmbError::Io)?;
        (data, record, sealed.is_none())
    };
    if let Some(gone) = &gone {
        record.set_gone(gone);
    }
    prepare(&mut record);
    let sealed = Sealed {
        generation: record.generation,
        len: record.local.as_ref().map_or(0, |local| local.len),
    };
    cache.sync_data(&data).map_err(disk_error)?;
    if first {
        cache.sync_data_dir().map_err(disk_error)?;
    }
    write_record(cache, &record)?;
    commit_record(shared, entry, Some(&record), tombs, |state| {
        state.set_sealed(sealed);
        if let Some(gone) = gone {
            state.gone = gone;
        }
    })
}

/// Recounts the key the entry copies from after a record write or removal
/// changed it, and wakes the entries that wait for a key it let go.
pub(super) fn recount_source(shared: &Shared, entry: &Arc<Entry>) {
    let changed = {
        let state = entry.state();
        state.counted.source.as_deref() != state.source()
    };
    if changed {
        shared.overlay.track(entry);
    }
}

/// Writes the record of the entry as it is now, sealing its local data if it
/// has some.
pub(super) fn persist(shared: &Shared, entry: &Arc<Entry>, force: bool) -> SmbResult<()> {
    let _seal = entry.lock_seal();
    persist_held(shared, entry, force)
}

/// [`persist`] for a caller that holds the `seal` lock of the entry.
pub(super) fn persist_held(shared: &Shared, entry: &Arc<Entry>, force: bool) -> SmbResult<()> {
    persist_with(shared, entry, force, None, None, |_| {})
}

/// [`persist_held`] for a caller that holds the lock of the keys to delete,
/// which it passes as `tombs`.
pub(super) fn persist_locked(
    shared: &Shared,
    entry: &Arc<Entry>,
    tombs: &MutexGuard<'_, ()>,
) -> SmbResult<()> {
    persist_with(shared, entry, true, None, Some(tombs), |_| {})
}

/// [`persist_held`] that also makes `gone`, when given, the keys the entry owns
/// to delete: the record says so, and the entry takes it in once the record is
/// written. If the record cannot be written the entry is as it was. A caller
/// that holds the lock of the keys to delete passes it as `tombs`.
pub(super) fn persist_with(
    shared: &Shared,
    entry: &Arc<Entry>,
    force: bool,
    gone: Option<Vec<String>>,
    tombs: TombsHeld<'_>,
    prepare: impl FnOnce(&mut EntryRecord),
) -> SmbResult<()> {
    if entry.state().local().is_some() {
        seal_with(shared, entry, force, gone, tombs, prepare)
    } else {
        record_with(shared, entry, gone, tombs, prepare)
    }
}

/// Takes the key of the entry off the record of the keys to delete that names
/// it, now that the entry has a record of its own. The caller holds the
/// `seal` lock of the entry, so the entry stays in the overlay meanwhile, and
/// passes the lock of the keys to delete as `tombs` if it holds it.
pub(super) fn superseded(shared: &Shared, entry: &Entry, tombs: TombsHeld<'_>) {
    let key = {
        let state = entry.state();
        if state.detached || state.is_dir() {
            return;
        }
        state.key.clone()
    };
    if shared.overlay.tomb_named(&key) {
        drop_superseded(shared, &[key], tombs);
    }
}

/// [`outcome::take_over`] for the marker object of the new directory `key` of
/// `held`, which has just been put.
pub(super) async fn take_over_marker(
    shared: &Arc<Shared>,
    held: &Held,
    key: &str,
) -> SmbResult<bool> {
    let marker = dir_prefix(key);
    blocking(shared, held, move |shared, entry| {
        outcome::take_over(shared, entry, &marker, &shared.jobs.stop)
    })
    .await
}

/// [`outcome::settle`] for the keys to delete that differ in case only from
/// the marker object of the new directory of `held`.
pub(super) async fn settle(
    shared: &Arc<Shared>,
    held: &Held,
    found: Vec<Variant>,
) -> SmbResult<()> {
    blocking(shared, held, move |shared, _| {
        outcome::settle(shared, found)
    })
    .await
}

/// Writes the record of the entry as it is now.
pub(super) async fn record(shared: &Arc<Shared>, held: &Held) -> SmbResult<()> {
    blocking(shared, held, record_now).await
}

/// Writes the record of the entry as it is now, on the calling thread.
pub(super) fn record_now(shared: &Shared, entry: &Arc<Entry>) -> SmbResult<()> {
    let _seal = entry.lock_seal();
    record_held(shared, entry)
}

/// [`record_now`] for a caller that holds the `seal` lock of the entry.
pub(super) fn record_held(shared: &Shared, entry: &Arc<Entry>) -> SmbResult<()> {
    record_with(shared, entry, None, None, |_| {})
}

/// [`record_held`] that also makes `gone`, when given, the keys the entry owns
/// to delete, as [`persist_with`] does.
fn record_with(
    shared: &Shared,
    entry: &Arc<Entry>,
    gone: Option<Vec<String>>,
    tombs: TombsHeld<'_>,
    prepare: impl FnOnce(&mut EntryRecord),
) -> SmbResult<()> {
    let cache = shared.local()?;
    let mut record = {
        let mut state = entry.state();
        state.attached()?;
        Entry::record(&mut state, &shared.prefix, shared.built).map_err(SmbError::Io)?
    };
    if let Some(gone) = &gone {
        record.set_gone(gone);
    }
    prepare(&mut record);
    write_record(cache, &record)?;
    if entry.state().pending_record == Some(RecordUpdate::RewriteAndDropData)
        && let Err(e) = cache.remove_data(&record.id)
    {
        warn!(error = %e, "a data file that is no longer needed could not be removed");
    }
    commit_record(shared, entry, Some(&record), tombs, |state| {
        if let Some(gone) = gone {
            state.gone = gone;
        }
    })
}

/// Puts the marker object of the directory `key` with `metadata`, and makes
/// the metadata cache hold the directory. A marker the store refuses because
/// the directory is there already counts as put, and the answer is `None`.
pub(super) async fn store_marker(
    shared: &Shared,
    key: &str,
    metadata: Metadata,
    retry: Retry,
) -> Result<Option<Arc<ObjectHead>>, S3Error> {
    let put = shared
        .client
        .put_object(&dir_prefix(key), Payload::empty(), &metadata, retry)
        .await;
    let head = match put {
        Ok(etag) => Some(Arc::new(ObjectHead {
            size: 0,
            etag,
            last_modified: SystemTime::now(),
            metadata,
        })),
        Err(e) if e.code() == Some("ExistingObjectIsDirectory") => {
            debug!(key, "the store has a directory where a marker was to go");
            None
        }
        Err(e) => return Err(e),
    };
    shared.remember(key, Known::Dir(head.clone()), RowKind::Dir);
    Ok(head)
}

/// Notes that the marker object of the new directory `key` is in the bucket,
/// as `head` describes it, or that the store has the directory without one.
/// If nothing about the directory changed since `generation`, the directory
/// has nothing left to keep: its record is removed and its own times are
/// dropped. Otherwise its record is rewritten.
///
/// A directory changes only through the `seal` lock, which is held here, so
/// the generation cannot move while this runs.
///
/// Returns whether the directory took the marker in: a directory that moved to
/// another key meanwhile took nothing in, and its marker at the new key is
/// still to be put.
pub(super) async fn marker_put(
    shared: &Arc<Shared>,
    held: &Held,
    generation: u64,
    key: &str,
    head: Option<Arc<ObjectHead>>,
) -> SmbResult<bool> {
    let marker = dir_prefix(key);
    blocking(shared, held, move |shared, entry| {
        let cache = shared.local()?;
        let _seal = entry.lock_seal();
        let (unchanged, id, keeps_keys) = {
            let mut state = entry.state();
            state.attached()?;
            if !state.is_write_key(&marker) {
                state.creating = false;
                return Ok(false);
            }
            (
                state.generation == generation,
                state.id.clone(),
                !state.gone.is_empty(),
            )
        };
        let gone = match id.filter(|_| unchanged && !keeps_keys) {
            Some(id) => match shared
                .overlay
                .remove_record(&shared.overlay.lock_tombs(), cache, &id)
            {
                Ok(()) => true,
                Err(e) => {
                    warn!(error = %e, "the record of a new directory could not be removed");
                    false
                }
            },
            None => false,
        };
        let record = {
            let mut state = entry.state();
            state.creating = false;
            state.set_marker_pending(false);
            state.may_exist = true;
            state.base = head.map(|head| Base::new(&shared.ahead, marker, head, false));
            if gone || (unchanged && keeps_keys) {
                state.own = None;
            }
            if gone {
                state.recorded = false;
                return Ok(true);
            }
            Entry::record(&mut state, &shared.prefix, shared.built).map_err(SmbError::Io)?
        };
        write_record(cache, &record)?;
        entry.state().recorded = true;
        Ok(true)
    })
    .await
}

/// Takes back a directory made but not put: its record is removed, and the
/// entry holds nothing. If the record cannot be removed, the entry stays as it
/// is. A directory that was deleted meanwhile keeps its record, which is the
/// tombstone record of its keys to delete by then.
pub(super) async fn abandon(shared: &Arc<Shared>, held: &Held) -> SmbResult<()> {
    blocking(shared, held, |shared, entry| {
        let cache = shared.local()?;
        let _seal = entry.lock_seal();
        let id = {
            let state = entry.state();
            if state.detached {
                return Ok(());
            }
            state.id.clone()
        };
        if let Some(id) = id {
            shared
                .overlay
                .remove_record(&shared.overlay.lock_tombs(), cache, &id)
                .map_err(disk_error)?;
        }
        let mut state = entry.state();
        state.creating = false;
        state.set_marker_pending(false);
        state.own = None;
        state.recorded = false;
        Ok(())
    })
    .await
}

/// Sets the times of the entry. Times not given stay.
pub(super) async fn set_times(
    shared: &Arc<Shared>,
    held: &Held,
    times: FileTimes,
) -> SmbResult<()> {
    if times == FileTimes::default() {
        return Ok(());
    }
    blocking(shared, held, move |shared, entry| {
        change_own(shared, entry, |own| apply_times(own, times))
    })
    .await
}

pub(super) fn apply_times(own: &mut Own, times: FileTimes) {
    for (slot, time) in own.times.iter_mut().zip([
        times.creation_time,
        times.last_access_time,
        times.last_write_time,
        times.change_time,
    ]) {
        if let Some(time) = time {
            *slot = time;
        }
    }
}

/// Sets the attributes of the entry to `attributes`, less those a client
/// cannot set.
pub(super) async fn set_attributes(
    shared: &Arc<Shared>,
    held: &Held,
    attributes: u32,
) -> SmbResult<()> {
    blocking(shared, held, move |shared, entry| {
        change_own(shared, entry, |own| apply_attributes(own, attributes))
    })
    .await
}

pub(super) fn apply_attributes(own: &mut Own, attributes: u32) {
    own.attributes = attributes & VALID_SET_ATTRIBUTES;
}

/// Changes the times or attributes of the entry, and its change time unless
/// `change` sets that. An entry without local data has its record written
/// before this returns; with local data, the record follows at the next
/// flush.
fn change_own(shared: &Shared, entry: &Arc<Entry>, change: impl FnOnce(&mut Own)) -> SmbResult<()> {
    let cache = shared.local()?;
    let _io = entry.lock_io();
    let _seal = entry.lock_seal();
    let _change = shared.overlay.first_change(entry)?;
    let (own, record) = {
        let mut state = entry.state();
        state.editable()?;
        let current = state.own_or_base(shared.built);
        let mut own = current;
        change(&mut own);
        if !own.changed_from(&current) {
            return Ok(());
        }
        if state.local().is_some() {
            state.own = Some(own);
            state.bump();
            return Ok(());
        }
        let mut record =
            Entry::record(&mut state, &shared.prefix, shared.built).map_err(SmbError::Io)?;
        record.times = own.times;
        record.attributes = own.attributes;
        record.meta_pending = true;
        record.generation += 1;
        (own, record)
    };
    write_record(cache, &record)?;
    commit_record(shared, entry, Some(&record), None, |state| {
        state.own = Some(own);
        state.bump();
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_largest_multipart_object_fits() {
        let limit = 50_000u64 << 30;
        check_size(limit).unwrap();
        assert!(matches!(check_size(limit + 1), Err(SmbError::DiskFull)));
    }

    #[test]
    fn times_and_attributes_not_given_stay() {
        let mut own = Own {
            times: [1, 2, 3, 4],
            attributes: 0x21,
        };
        apply_times(
            &mut own,
            FileTimes {
                last_write_time: Some(30),
                ..FileTimes::default()
            },
        );
        assert_eq!(own.times, [1, 2, 30, 4]);
        apply_times(
            &mut own,
            FileTimes {
                creation_time: Some(10),
                last_access_time: Some(20),
                change_time: Some(40),
                ..FileTimes::default()
            },
        );
        assert_eq!(own.times, [10, 20, 30, 40]);
        apply_times(&mut own, FileTimes::default());
        assert_eq!(own.times, [10, 20, 30, 40]);
    }

    #[test]
    fn attributes_a_client_cannot_set_are_dropped() {
        let mut own = Own {
            times: [0; 4],
            attributes: 0,
        };
        apply_attributes(&mut own, 0x21 | 0x10 | 0x80);
        assert_eq!(own.attributes, 0x21);
        apply_attributes(&mut own, 0);
        assert_eq!(own.attributes, 0);
    }
}
