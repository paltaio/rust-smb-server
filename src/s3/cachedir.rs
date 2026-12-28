//! The cache directory: its lock, its identity, and the data files and
//! records in it.
//!
//! ```text
//! lock          held while a backend uses the directory
//! reserve       blocks for journal writes on a full volume
//! identity      the endpoint, bucket, prefix and case setting the directory
//!               belongs to
//! data/<id>     the local data of an entry
//! records/<id>  the record of an entry or tombstone
//! conflicts/    records and data files that could not be used
//! tmp/          staged writes and committed unlinks (<id>.deleted)
//! ```
//!
//! An id is 128 random bits as 32 hexadecimal digits.

mod space;

pub(super) use space::{Reservation, allocated};

use std::collections::hash_map::Entry as MapEntry;
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File, TryLockError};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use tracing::{debug, error, warn};

use crate::backend::VolumeInfo;

use super::data::{self, DataFile, private_options};
use super::error::S3Error;
use super::keys::{Slot, dir_prefix, join_key, slot};
use super::record::{
    BatchRecord, EntryRecord, MAX_RECORD_LEN, Record, RecordId, TombstoneRecord, escape,
};

const SUBDIRS: [&str; 4] = ["data", "records", "conflicts", "tmp"];

/// A cache directory this process holds the lock of.
pub(crate) struct CacheDir {
    root: PathBuf,
    space: space::Space,
    /// A committed move whose target could not be retired. Replacing
    /// renames hold the tombstone lock, so only one can reach this point.
    pending: Mutex<Option<(RecordId, TombstoneRecord)>>,
    /// Holds the lock until the backend is gone, and names the volume of the
    /// directory.
    lock: File,
    #[cfg(test)]
    pub(crate) hooks: Hooks,
}

/// What a test makes the directory do: the number of the next calls that
/// fail, and a count of calls.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Hooks {
    pub(crate) refreshed: tokio::sync::Notify,
    pub(crate) creating_data: Mutex<Option<super::jobs::Gates>>,
    pub(crate) volume: Mutex<Option<VolumeInfo>>,
    pub(crate) denials: AtomicUsize,
    #[cfg(unix)]
    pub(crate) fail_rename_sync: AtomicBool,
    pub(crate) record_writes: AtomicUsize,
    /// The record writes that succeed before `record_writes` starts to fail.
    pub(crate) record_write_skips: AtomicUsize,
    /// The records written and removed, in order. Calls that a hook made fail
    /// are left out.
    pub(crate) record_ops: Mutex<Vec<(RecordOp, RecordId)>>,
    pub(crate) record_removals: AtomicUsize,
    /// A failed data write has put the first half of its bytes in the file.
    pub(crate) data_writes: AtomicUsize,
    /// Calls of `sync_data_dir`.
    pub(crate) data_dir_syncs: AtomicUsize,
    pub(crate) record_dir_syncs: AtomicUsize,
    /// A failed move of a data file to `conflicts/` leaves the file where it
    /// was.
    pub(crate) data_moves: AtomicUsize,
    /// The failures injected are those of a full disk.
    pub(crate) disk_full: AtomicBool,
    /// The syncs of data files wait, with the file open, while this is set.
    pub(crate) hold_syncs: AtomicBool,
    /// Syncs of data files that began.
    pub(crate) data_syncs: AtomicUsize,
}

/// What a call of the directory did to a record.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordOp {
    Write,
    Remove,
}

#[cfg(test)]
impl Hooks {
    fn take(&self, counter: &AtomicUsize) -> io::Result<()> {
        let left = counter.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
        match left {
            Ok(_) if self.disk_full.load(Ordering::SeqCst) => {
                Err(io::ErrorKind::StorageFull.into())
            }
            Ok(_) => Err(io::Error::other("injected failure")),
            Err(_) => Ok(()),
        }
    }

    fn log(&self, op: RecordOp, id: &RecordId) {
        self.record_ops
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((op, id.clone()));
    }

    /// Counts a sync that begins and keeps it waiting while a test holds the
    /// syncs, for 60 s at most.
    fn hold_sync(&self) {
        self.data_syncs.fetch_add(1, Ordering::SeqCst);
        for _ in 0..6000 {
            if !self.hold_syncs.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

/// What the records of a cache directory say.
#[derive(Default)]
pub(crate) struct Recovered {
    /// The entries, with the data file of those that have local data.
    pub(crate) entries: Vec<(EntryRecord, Option<DataFile>)>,
    pub(crate) tombstones: Vec<TombstoneRecord>,
    pub(super) batches: Vec<BatchRecord>,
    pub(super) pending_deletes: HashMap<RecordId, Option<S3Error>>,
}

/// The text of the `identity` file for a backend of `bucket` at `endpoint`,
/// serving the keys below `prefix`, whose names match without regard to case
/// when `case_insensitive`.
pub(crate) fn identity(
    endpoint: &str,
    bucket: &str,
    prefix: &str,
    case_insensitive: bool,
) -> String {
    format!(
        "smb-s3-cache 1\nendpoint {}\nbucket {}\nprefix {}\ncase_insensitive {case_insensitive}\n",
        escape(endpoint),
        escape(bucket),
        escape(prefix)
    )
}

/// A random id.
pub(crate) fn new_id() -> io::Result<RecordId> {
    let mut bytes = [0u8; 16];
    crate::utils::fill_random(&mut bytes).map_err(io::Error::other)?;
    Ok(RecordId::from_bytes(&bytes))
}

pub(super) fn cache_error(e: io::Error) -> S3Error {
    S3Error::Cache(Arc::new(e))
}

fn mismatch() -> S3Error {
    S3Error::InvalidArgument(
        "the cache directory belongs to another endpoint, bucket, prefix or case setting",
    )
}

impl Drop for CacheDir {
    /// Releases the lock before the descriptor closes. A process that starts
    /// while the directory is open holds a copy of the descriptor until it
    /// runs its program, and the lock stays with the open file for as long as
    /// a copy lives.
    fn drop(&mut self) {
        let _ = self.lock.unlock();
    }
}

impl CacheDir {
    /// Makes the directory `root` if it is missing, takes its lock, and
    /// checks that it belongs to `identity`. Discards uncommitted writes.
    ///
    /// # Errors
    ///
    /// Fails when the directory cannot be made or used, when another backend
    /// holds its lock, and when it belongs to another identity. On Windows it
    /// also fails on a volume that does not delete with POSIX semantics, such
    /// as an SMB share.
    pub(crate) fn open(root: &Path, identity: &str) -> Result<CacheDir, S3Error> {
        let mut dirs = DirBuilder::new();
        dirs.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            dirs.mode(0o700);
        }
        dirs.create(root).map_err(cache_error)?;
        for name in SUBDIRS {
            dirs.create(root.join(name)).map_err(cache_error)?;
        }

        let lock = private_options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join("lock"))
            .map_err(cache_error)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(S3Error::InvalidArgument(
                    "the cache directory is in use by another backend",
                ));
            }
            Err(TryLockError::Error(e)) => return Err(cache_error(e)),
        }
        let dir = CacheDir {
            root: root.to_owned(),
            space: space::Space::default(),
            pending: Mutex::new(None),
            lock,
            #[cfg(test)]
            hooks: Hooks::default(),
        };

        let temporary = list_names(&root.join("tmp")).map_err(cache_error)?;
        match fs::read(root.join("identity")) {
            Ok(found) if found == identity.as_bytes() => {}
            Ok(_) => return Err(mismatch()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if temporary.iter().any(|name| deleted_id(name).is_some())
                    || !list_names(&root.join("records"))
                        .map_err(cache_error)?
                        .is_empty()
                    || !list_names(&root.join("data"))
                        .map_err(cache_error)?
                        .is_empty()
                {
                    return Err(S3Error::InvalidArgument(
                        "the cache directory has files and no identity",
                    ));
                }
                dir.write_file("identity", root.join("identity"), identity)
                    .map_err(cache_error)?;
            }
            Err(e) => return Err(cache_error(e)),
        }

        for name in temporary {
            if deleted_id(&name).is_some() {
                continue;
            }
            let path = root.join("tmp").join(name);
            if fs::remove_file(&path).is_err() {
                let _ = fs::remove_dir_all(&path);
            }
        }
        #[cfg(windows)]
        check_posix_delete(&root.join("tmp").join("probe"))?;
        Ok(dir)
    }

    /// Writes `text` to `tmp/<name>`, syncs it, and moves it to `target`. On
    /// Unix hosts it then syncs the directory of `target`.
    fn write_file(&self, name: &str, target: PathBuf, text: &str) -> io::Result<()> {
        self.install_file(name, &target, text)?;
        self.sync_parent(&target)
    }

    fn install_file(&self, name: &str, target: &Path, text: &str) -> io::Result<()> {
        let tmp = self.stage(name, text)?;
        if let Err(error) = fs::rename(&tmp, target) {
            let _ = fs::remove_file(tmp);
            return Err(error);
        }
        Ok(())
    }

    fn stage(&self, name: &str, text: &str) -> io::Result<PathBuf> {
        let tmp = self.root.join("tmp").join(name);
        let mut file = private_options()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        if let Err(error) = file
            .write_all(text.as_bytes())
            .and_then(|()| file.sync_all())
        {
            drop(file);
            let _ = fs::remove_file(tmp);
            return Err(error);
        }
        Ok(tmp)
    }

    fn sync_parent(&self, target: &Path) -> io::Result<()> {
        #[cfg(all(test, unix))]
        crate::tests::faulty::check_fsync(&self.hooks.fail_rename_sync)?;
        match target.parent() {
            #[cfg(test)]
            Some(dir) if dir == self.root.join("records") => self.sync_records(),
            Some(dir) => sync_dir(dir),
            None => Ok(()),
        }
    }

    fn sync_records(&self) -> io::Result<()> {
        #[cfg(test)]
        self.hooks.record_dir_syncs.fetch_add(1, Ordering::SeqCst);
        sync_dir(&self.root.join("records"))
    }

    /// The ids of the entries the batch record `id` lists, in order, or `None`
    /// if the record is not there.
    #[cfg(test)]
    pub(crate) fn batch_members(&self, id: &RecordId) -> Option<Vec<RecordId>> {
        let bytes = fs::read(self.record_path(id)).ok()?;
        match Record::decode(&bytes).expect("a record that decodes") {
            Record::Batch(batch) => Some(batch.members.into_iter().map(|m| m.id).collect()),
            other => panic!("not a batch record: {other:?}"),
        }
    }

    fn data_path(&self, id: &RecordId) -> PathBuf {
        self.root.join("data").join(id.as_str())
    }

    fn record_path(&self, id: &RecordId) -> PathBuf {
        self.root.join("records").join(id.as_str())
    }

    /// Makes the data file of entry `id`, `len` bytes of holes. It holds the
    /// descriptor it was made with.
    pub(crate) fn create_data(&self, id: &RecordId, len: u64) -> io::Result<DataFile> {
        self.create_for(id, len, len)
    }

    pub(super) fn create_for(&self, id: &RecordId, len: u64, end: u64) -> io::Result<DataFile> {
        let claim = self.reservation();
        if end != 0 {
            self.admit(&claim, end, 0)?;
        }
        let path = self.data_path(id);
        #[cfg(test)]
        super::jobs::pause_blocking(&self.hooks.creating_data);
        let file = data::create(&path, len)?;
        Ok(DataFile::reserved(path, Some(file), claim))
    }

    pub(crate) fn remove_data(&self, id: &RecordId) -> io::Result<()> {
        ignore_missing(fs::remove_file(self.data_path(id)))?;
        self.restore_reserve();
        Ok(())
    }

    fn deleted_path(&self, id: &RecordId) -> PathBuf {
        self.root.join("tmp").join(format!("{id}.deleted"))
    }

    fn clear_deleted(&self, id: &RecordId) -> io::Result<()> {
        match fs::remove_file(self.deleted_path(id)) {
            Ok(()) => sync_dir(&self.root.join("tmp")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// The old record carries the delete intent until the tombstone commits.
    /// A batch must stay at its own name for the other members.
    pub(super) fn reclaim(
        &self,
        record: &TombstoneRecord,
        batch: Option<&RecordId>,
    ) -> io::Result<Option<io::Error>> {
        let id = &record.id;
        self.retry_replace(Some(id))?;
        #[cfg(test)]
        self.hooks.take(&self.hooks.record_removals)?;
        let _reserve = self.reclaim_guard()?;
        let path = self.record_path(id);
        let moved = self.deleted_path(id);
        let linked = match batch {
            Some(batch) => match fs::hard_link(self.record_path(batch), &moved) {
                Ok(()) => true,
                // The batch may have finished after the caller read its id.
                Err(error) if error.kind() == io::ErrorKind::NotFound => false,
                Err(error) => return Err(error),
            },
            None => false,
        };
        if !linked {
            fs::rename(&path, &moved)?;
        }
        let result = sync_dir(&self.root.join("tmp"))
            .and_then(|()| self.sync_parent(&path))
            .and_then(|()| ignore_missing(fs::remove_file(self.data_path(id))));
        if let Err(error) = result {
            if linked {
                self.clear_deleted(id)?;
            } else {
                fs::rename(&moved, &path)?;
                self.sync_parent(&path)?;
                sync_dir(&self.root.join("tmp"))?;
            }
            return Err(error);
        }
        #[cfg(test)]
        self.hooks.log(RecordOp::Remove, id);
        if record.keys.is_empty() {
            return Ok(None);
        }
        Ok(self
            .write_tombstone(record)
            .and_then(|()| self.clear_deleted(id))
            .err())
    }

    fn write_tombstone(&self, record: &TombstoneRecord) -> io::Result<()> {
        #[cfg(test)]
        self.before_record(&record.id)?;
        self.write_file(
            record.id.as_str(),
            self.record_path(&record.id),
            &record.encode(),
        )
    }

    /// Writes all of `bytes` at `offset` of a data file.
    pub(crate) fn write_data(&self, file: &File, bytes: &[u8], offset: u64) -> io::Result<()> {
        #[cfg(test)]
        if let Err(e) = self.hooks.take(&self.hooks.data_writes) {
            data::write_all_at(file, &bytes[..bytes.len() / 2], offset)?;
            return Err(e);
        }
        data::write_all_at(file, bytes, offset)
    }

    /// Makes the data of `data` durable.
    pub(crate) fn sync_data(&self, data: &DataFile) -> io::Result<()> {
        let file = data.file()?;
        #[cfg(test)]
        self.hooks.hold_sync();
        file.sync_all()
    }

    /// On Unix hosts, syncs the directory of the data files, so their names
    /// survive a crash.
    pub(crate) fn sync_data_dir(&self) -> io::Result<()> {
        #[cfg(test)]
        self.hooks.data_dir_syncs.fetch_add(1, Ordering::SeqCst);
        sync_dir(&self.root.join("data"))
    }

    /// Stores the record `id` with `text`. On success the record is whole on
    /// disk. On failure the file holds either the previous record or the new
    /// one, never a partial write.
    pub(crate) fn write_record(&self, id: &RecordId, text: &str) -> io::Result<()> {
        self.retry_replace(Some(id))?;
        self.store_record(id, text)?;
        self.clear_deleted(id)
    }

    fn store_record(&self, id: &RecordId, text: &str) -> io::Result<()> {
        #[cfg(test)]
        self.before_record(id)?;
        self.journal(text.len(), || {
            self.write_file(id.as_str(), self.record_path(id), text)
        })
    }

    #[cfg(test)]
    fn before_record(&self, id: &RecordId) -> io::Result<()> {
        let skipped =
            self.hooks
                .record_write_skips
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
        if skipped.is_err() {
            self.hooks.take(&self.hooks.record_writes)?;
        }
        self.hooks.log(RecordOp::Write, id);
        Ok(())
    }

    pub(crate) fn remove_record(&self, id: &RecordId) -> io::Result<()> {
        self.retry_replace(Some(id))?;
        self.unlink_record(id)?;
        self.clear_deleted(id)
    }

    fn unlink_record(&self, id: &RecordId) -> io::Result<()> {
        self.unlink_record_file(id)?;
        self.sync_records()?;
        self.restore_reserve();
        Ok(())
    }

    fn unlink_record_file(&self, id: &RecordId) -> io::Result<()> {
        #[cfg(test)]
        {
            self.hooks.take(&self.hooks.record_removals)?;
            self.hooks.log(RecordOp::Remove, id);
        }
        ignore_missing(fs::remove_file(self.record_path(id)))
    }

    /// Sync the completed changes even if a later record fails. Until then
    /// the delete markers must stay in place for recovery.
    pub(super) fn rewrite_tombs(&self, records: &[TombstoneRecord]) -> io::Result<()> {
        let mut done = 0;
        let result = records.iter().try_for_each(|record| {
            let id = &record.id;
            self.retry_replace(Some(id))?;
            if record.keys.is_empty() {
                self.unlink_record_file(id)?;
            } else {
                #[cfg(test)]
                self.before_record(id)?;
                let text = record.encode();
                self.journal(text.len(), || {
                    self.install_file(id.as_str(), &self.record_path(id), &text)
                })?;
            }
            done += 1;
            Ok(())
        });
        if done == 0 {
            return result;
        }
        let changed = &records[..done];
        #[cfg(all(test, unix))]
        if changed.iter().any(|record| !record.keys.is_empty()) {
            crate::tests::faulty::check_fsync(&self.hooks.fail_rename_sync)?;
        }
        self.sync_records()?;
        if changed.iter().any(|record| record.keys.is_empty()) {
            self.restore_reserve();
        }
        for record in changed {
            self.clear_deleted(&record.id)?;
        }
        result
    }

    /// Commit the new name before touching the old target. Once committed,
    /// cleanup can be retried, but the rename cannot be rolled back.
    pub(super) fn replace(
        &self,
        entry: &mut EntryRecord,
        target: &TombstoneRecord,
    ) -> io::Result<()> {
        self.retry_replace(None)?;
        entry.replaces = Some(target.clone());
        let text = entry.encode();
        if text.len() as u64 > MAX_RECORD_LEN {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.commit_move(&entry.id, &text)?;
        if let Err(e) = self.retire(target) {
            warn!(error = %e, "the replaced record could not be retired");
            *self.pending.lock().unwrap_or_else(PoisonError::into_inner) =
                Some((entry.id.clone(), target.clone()));
        }
        Ok(())
    }

    /// A directory sync can fail after rename has installed the transition.
    /// Keep the previous inode until that sync succeeds, even on a full disk.
    #[cfg(unix)]
    fn commit_move(&self, id: &RecordId, text: &str) -> io::Result<()> {
        #[cfg(test)]
        self.before_record(id)?;
        self.journal(text.len(), || self.install_move(id, text))
    }

    #[cfg(unix)]
    fn install_move(&self, id: &RecordId, text: &str) -> io::Result<()> {
        let path = self.record_path(id);
        let backup = self.root.join("tmp").join(format!("{id}.previous"));
        ignore_missing(fs::remove_file(&backup))?;
        let tmp = self.stage(id.as_str(), text)?;
        let saved = match fs::hard_link(&path, &backup) {
            Ok(()) => true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => {
                let _ = fs::remove_file(tmp);
                return Err(e);
            }
        };
        let installed = fs::rename(&tmp, &path);
        if installed.is_err() {
            let _ = fs::remove_file(tmp);
        }
        if installed.is_ok()
            && let Err(error) = self.sync_parent(&path)
        {
            if saved {
                fs::rename(backup, &path)?;
            } else {
                fs::remove_file(&path)?;
            }
            self.sync_parent(&path)?;
            return Err(error);
        }
        if saved && let Err(error) = fs::remove_file(backup) {
            warn!(%error, "the previous record could not be removed from the temporary directory");
        }
        installed
    }

    #[cfg(not(unix))]
    fn commit_move(&self, id: &RecordId, text: &str) -> io::Result<()> {
        self.store_record(id, text)
    }

    /// Neither record can change while recovery still needs the transition.
    fn retry_replace(&self, id: Option<&RecordId>) -> io::Result<()> {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((source, target)) = pending.as_ref()
            && id.is_none_or(|id| id == source || id == &target.id)
        {
            self.retire(target)?;
            *pending = None;
        }
        Ok(())
    }

    fn retire(&self, target: &TombstoneRecord) -> io::Result<()> {
        if target.keys.is_empty() {
            self.unlink_record(&target.id)?;
            if let Err(e) = self.remove_data(&target.id) {
                warn!(error = %e, "the replaced data file could not be removed");
            }
            return Ok(());
        }
        // The committed source carries the deletion list. Leave the old
        // record in place until its tombstone commits, even if staging fails.
        {
            let _reserve = self.retire_guard()?;
            ignore_missing(fs::remove_file(self.data_path(&target.id)))?;
            self.write_tombstone(target)?;
        }
        self.restore_reserve();
        Ok(())
    }

    /// Moves the data file of entry `id` to `target`. A file that is not
    /// there is left out.
    fn move_data(&self, id: &RecordId, target: &Path) -> io::Result<()> {
        #[cfg(test)]
        self.hooks.take(&self.hooks.data_moves)?;
        ignore_missing(fs::rename(self.data_path(id), target))
    }

    /// Moves the data file and then the record of entry `id` to `conflicts/`,
    /// under a new id, syncing `conflicts/` in between. A file that is not
    /// there is left out. If the data file cannot be moved, both stay where
    /// they are.
    pub(crate) fn keep_conflict(&self, id: &RecordId) -> io::Result<RecordId> {
        self.retry_replace(Some(id))?;
        let fresh = new_id()?;
        let conflicts = self.root.join("conflicts");
        self.move_data(id, &conflicts.join(format!("{fresh}.data")))?;
        sync_dir(&conflicts)?;
        ignore_missing(fs::rename(
            self.record_path(id),
            conflicts.join(format!("{fresh}.record")),
        ))?;
        sync_dir(&self.root.join("records"))?;
        sync_dir(&conflicts)?;
        Ok(fresh)
    }

    /// The size and free space of the volume of the directory.
    #[cfg(unix)]
    pub(crate) fn volume_info(&self) -> io::Result<VolumeInfo> {
        #[cfg(test)]
        if let Some(info) = self.hooks.volume.lock().unwrap().clone() {
            return Ok(info);
        }
        crate::host::volume_info_of(&self.lock, None)
    }

    /// The size and free space of the volume of the directory.
    #[cfg(windows)]
    pub(crate) fn volume_info(&self) -> io::Result<VolumeInfo> {
        #[cfg(test)]
        if let Some(info) = self.hooks.volume.lock().unwrap().clone() {
            return Ok(info);
        }
        crate::host::volume_info_of(&self.lock)
    }

    /// Reads the records back. A record that cannot be used moves to
    /// `conflicts/` with an error in the log, with its data file if it has
    /// one. Data files that no record uses are deleted. A key to delete that
    /// an entry holds is dropped from its tombstone record, which is removed
    /// when it has no key left. Keys match as spelled.
    ///
    /// The entries of a batch record that a directory rename wrote get records
    /// of their own, and the batch goes. If space runs out, the worker
    /// resumes this step. An entry that has a record of its own
    /// with the generation the batch gives it or a newer one, or a tombstone
    /// record, is not taken from the batch.
    ///
    /// # Errors
    ///
    /// Fails when a directory cannot be listed or synced, a record cannot be
    /// written, rewritten or removed, or an unused data file cannot be
    /// deleted.
    pub(crate) fn recover(&self, prefix: &str, fold: bool) -> io::Result<Recovered> {
        self.prepare_reserve();
        let mut names = list_names(&self.root.join("records"))?;
        names.sort();
        let inside = dir_prefix(prefix);
        let mut recovered = Recovered::default();
        let mut keys = HashSet::new();
        let mut exact = HashSet::new();
        let mut dead_keys = HashSet::new();
        let mut live = HashSet::new();
        let mut tombstones = Vec::new();

        let mut found: Vec<(OsString, RecordId, Record)> = Vec::new();
        for name in names {
            let Some(id) = name.to_str().and_then(RecordId::parse) else {
                self.quarantine(&name, None, "the file name is not a record id", &mut live);
                continue;
            };
            let decoded = match read_capped(&self.record_path(&id)) {
                Ok(bytes) => Record::decode(&bytes).map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            };
            match decoded {
                Ok(record) if *record.id() == id => found.push((name, id, record)),
                Ok(_) => {
                    self.quarantine(&name, Some(&id), "the record has another id", &mut live);
                }
                Err(why) => self.quarantine(&name, Some(&id), &why, &mut live),
            }
        }

        self.finish_replacements(&mut found, prefix, fold, &mut live, &mut recovered)?;
        let markers = self.recover_deletes(&mut found, prefix, &mut live)?;
        let (batches, found): (Vec<_>, Vec<_>) = found
            .into_iter()
            .partition(|(_, _, record)| matches!(record, Record::Batch(_)));
        let Adopted {
            entries: adopted,
            replaced,
        } = adopt(&batches, &found);

        let mut pending = HashMap::new();
        for (name, id, record) in found {
            match record {
                Record::Batch(_) => {}
                Record::Tombstone(tombstone) => {
                    if !tombstone.keys.iter().all(|key| key.starts_with(&inside)) {
                        self.quarantine(
                            &name,
                            Some(&id),
                            "the key is outside the prefix",
                            &mut live,
                        );
                    } else if tombstone.keys.iter().any(|key| dead_keys.contains(key)) {
                        self.quarantine(
                            &name,
                            Some(&id),
                            "another record has the same key",
                            &mut live,
                        );
                    } else {
                        dead_keys.extend(tombstone.keys.iter().cloned());
                        tombstones.push(tombstone);
                    }
                }
                Record::Entry(_) if replaced.contains(&id) => {}
                Record::Entry(entry) => match self.revive(&entry, prefix, fold, &mut keys) {
                    Ok(data) => revived(*entry, data, &mut exact, &mut live, &mut recovered),
                    Err(why) => self.quarantine(&name, Some(&id), &why, &mut live),
                },
            }
        }
        for member in adopted {
            match self.revive(&member, prefix, fold, &mut keys) {
                Ok(data) => {
                    if let Err(error) = self.write_record(&member.id, &member.encode()) {
                        if error.kind() != io::ErrorKind::StorageFull {
                            return Err(error);
                        }
                        pending.insert(member.id.clone(), member.generation);
                    }
                    revived(member, data, &mut exact, &mut live, &mut recovered);
                }
                Err(why) => self.reject(&member, &why, &mut live),
            }
        }
        for (name, _, record) in batches {
            if let Record::Batch(batch) = record
                && batch
                    .members
                    .iter()
                    .any(|member| pending.get(&member.id) == Some(&member.generation))
            {
                recovered.batches.push(batch);
            } else {
                ignore_missing(fs::remove_file(self.root.join("records").join(name)))?;
            }
        }

        sync_dir(&self.root.join("records"))?;
        let covered: HashSet<_> = recovered
            .batches
            .iter()
            .flat_map(|batch| batch.members.iter().map(|member| &member.id))
            .collect();
        for mut tombstone in tombstones {
            let held = tombstone.keys.len();
            tombstone.keys.retain(|key| !exact.contains(key));
            tombstone.apart.retain(|key| !exact.contains(key));
            let id = &tombstone.id;
            if recovered.pending_deletes.contains_key(id) {
                if !tombstone.keys.is_empty() {
                    recovered.tombstones.push(tombstone);
                }
                continue;
            }
            if tombstone.keys.is_empty() {
                if covered.contains(id) {
                    recovered.pending_deletes.insert(id.clone(), None);
                } else {
                    self.remove_record(id)?;
                }
                continue;
            }
            if (markers.contains(id) || tombstone.keys.len() != held)
                && let Err(error) = self.write_record(id, &tombstone.encode())
            {
                if error.kind() != io::ErrorKind::StorageFull {
                    return Err(error);
                }
                recovered
                    .pending_deletes
                    .insert(id.clone(), Some(cache_error(error)));
            }
            recovered.tombstones.push(tombstone);
        }

        // A record at the base still hides older moves and pending deletes.
        let mut entries = Vec::new();
        for (entry, data) in recovered.entries {
            if entry.upload_id.is_some()
                || entry.has_work()
                || covered.contains(&entry.id)
                || !recovered.pending_deletes.is_empty()
            {
                entries.push((entry, data));
            } else {
                self.remove_record(&entry.id)?;
            }
        }
        recovered.entries = entries;
        for name in list_names(&self.root.join("data"))? {
            if name
                .to_str()
                .and_then(RecordId::parse)
                .is_none_or(|id| !live.contains(&id))
            {
                debug!(file = ?name, "a data file without a record was deleted");
                ignore_missing(fs::remove_file(self.root.join("data").join(&name)))?;
            }
        }
        sync_dir(&self.root.join("records"))?;
        sync_dir(&self.root.join("conflicts"))?;
        self.restore_reserve();
        for (entry, data) in &recovered.entries {
            if let (Some(local), Some(data)) = (&entry.local, data) {
                if local.len > super::parts::MAX_OBJECT_SIZE {
                    data.claim.block();
                    continue;
                }
                let file = data.file()?;
                if let Err(error) = self.admit(
                    &data.claim,
                    local.len,
                    allocated(&file, local.present.bytes())?,
                ) {
                    if error.kind() != io::ErrorKind::StorageFull {
                        return Err(error);
                    }
                    data.claim.block();
                }
            }
        }
        Ok(recovered)
    }

    /// Replay a committed unlink before any data file can be revived.
    /// A tombstone at the original name already includes any later edits.
    fn recover_deletes(
        &self,
        found: &mut Vec<(OsString, RecordId, Record)>,
        prefix: &str,
        live: &mut HashSet<RecordId>,
    ) -> io::Result<HashSet<RecordId>> {
        let mut markers = HashSet::new();
        let mut damaged = HashSet::new();
        // A full disk can leave an older batch in place across restarts.
        // The conflict name retains the member id even if its bytes are lost.
        if found.iter().any(|(_, _, r)| matches!(r, Record::Batch(_))) {
            for file in fs::read_dir(self.root.join("conflicts"))? {
                let name = file?.file_name();
                if let Some((saved, marker)) = name.to_str().and_then(|s| s.split_once('.'))
                    && RecordId::parse(saved).is_some()
                    && let Some(id) = deleted_id(OsStr::new(marker))
                {
                    damaged.insert(id);
                }
            }
        }
        let mut claimed = HashSet::new();
        for (_, _, record) in found.iter() {
            if let Record::Tombstone(tomb) = record {
                claimed.extend(tomb.keys.iter().cloned());
            }
        }
        for name in list_names(&self.root.join("tmp"))? {
            let Some(id) = deleted_id(&name) else {
                continue;
            };
            let own = found
                .iter()
                .find(|(_, other, _)| *other == id)
                .map(|(_, _, record)| record);
            let mut tomb = match self.read_delete(&id, prefix, own) {
                Ok(tomb) => tomb,
                Err(reason) => {
                    match self.quarantine_delete(&id, own) {
                        Ok(saved) => {
                            error!(%id, %reason, %saved, "a pending deletion was moved to conflicts")
                        }
                        Err(error) => {
                            error!(%id, %reason, %error, "could not move a pending deletion to conflicts");
                            live.insert(id.clone());
                        }
                    }
                    damaged.insert(id);
                    continue;
                }
            };
            if matches!(own, Some(Record::Tombstone(_))) {
                self.clear_deleted(&id)?;
                continue;
            }
            tomb.apart.retain(|key| !claimed.contains(key));
            tomb.keys.retain(|key| claimed.insert(key.clone()));
            ignore_missing(fs::remove_file(self.data_path(&id)))?;
            // Only write the tombstone after the live entries have claimed their keys.
            markers.insert(id.clone());
            found.retain(|(_, other, _)| *other != id);
            found.push((OsString::from(id.as_str()), id, Record::Tombstone(tomb)));
        }
        if !damaged.is_empty() {
            found.retain_mut(|(_, id, record)| match record {
                Record::Entry(_) => !damaged.contains(id),
                Record::Batch(batch) => {
                    batch.members.retain(|member| !damaged.contains(&member.id));
                    true
                }
                Record::Tombstone(_) => true,
            });
        }
        Ok(markers)
    }

    fn read_delete(
        &self,
        id: &RecordId,
        prefix: &str,
        own: Option<&Record>,
    ) -> io::Result<TombstoneRecord> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid pending deletion");
        let bytes = read_capped(&self.deleted_path(id))?;
        let mut entry = match Record::decode(&bytes).map_err(io::Error::other)? {
            Record::Entry(entry) if entry.id == *id => *entry,
            Record::Batch(batch) => batch
                .members
                .into_iter()
                .find(|m| m.id == *id)
                .ok_or_else(invalid)?,
            _ => return Err(invalid()),
        };
        let inside = dir_prefix(prefix);
        let valid = |entry: &EntryRecord| {
            !entry.is_dir
                && entry.key == join_key(prefix, &entry.path)
                && entry.gone.iter().all(|key| key.starts_with(&inside))
        };
        if !valid(&entry) || matches!(own, Some(Record::Batch(_))) {
            return Err(invalid());
        }
        if let Some(Record::Entry(own)) = own
            && own.generation >= entry.generation
        {
            if !valid(own) {
                return Err(invalid());
            }
            entry = (**own).clone();
        }
        let mut keys = entry.gone;
        if (entry.remote || entry.base.is_some_and(|base| base.key == entry.key))
            && !keys.contains(&entry.key)
        {
            keys.push(entry.key);
        }
        Ok(TombstoneRecord {
            id: id.clone(),
            keys,
            apart: entry.apart,
        })
    }

    fn quarantine_delete(&self, id: &RecordId, own: Option<&Record>) -> io::Result<String> {
        let saved = format!("{}.{id}", new_id()?);
        let conflicts = self.root.join("conflicts");
        self.move_data(id, &conflicts.join(format!("{saved}.data")))?;
        sync_dir(&conflicts)?;
        if matches!(own, Some(Record::Entry(_))) {
            fs::rename(
                self.record_path(id),
                conflicts.join(format!("{saved}.record")),
            )?;
            sync_dir(&conflicts)?;
            self.sync_records()?;
        }
        fs::rename(
            self.deleted_path(id),
            conflicts.join(format!("{saved}.deleted")),
        )?;
        sync_dir(&conflicts)?;
        sync_dir(&self.root.join("tmp"))?;
        Ok(saved)
    }

    /// Resolve moves before checking for duplicate names. A missing target
    /// or a tombstone means cleanup already ran. Its keys may have changed
    /// since then, so never replay the original deletion list over it.
    fn finish_replacements(
        &self,
        found: &mut Vec<(OsString, RecordId, Record)>,
        prefix: &str,
        fold: bool,
        live: &mut HashSet<RecordId>,
        recovered: &mut Recovered,
    ) -> io::Result<()> {
        let mut targets = HashMap::new();
        for (at, (_, _, record)) in found.iter().enumerate() {
            if let Record::Entry(entry) = record
                && let Some(target) = &entry.replaces
            {
                targets.insert(target.id.clone(), at);
            }
        }
        if targets.is_empty() {
            return Ok(());
        }
        let mut removed = HashSet::new();
        for at in 0..found.len() {
            let (_, id, record) = &found[at];
            let Some(&source) = targets.get(id) else {
                continue;
            };
            let (name, source_id, moved) = &found[source];
            let (Record::Entry(old), Record::Entry(entry)) = (record, moved) else {
                continue;
            };
            let Some(target) = &entry.replaces else {
                continue;
            };
            if old.is_dir || slot(&old.key, fold) != slot(&entry.key, fold) {
                continue;
            }
            // A damaged move must not destroy the only usable copy.
            if let Err(why) = self.validate(entry, prefix) {
                self.quarantine(name, Some(source_id), &why, live);
                removed.insert(source_id.clone());
                continue;
            }
            if let Err(error) = self.retire(target) {
                if error.kind() != io::ErrorKind::StorageFull {
                    return Err(error);
                }
                *self.pending.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some((source_id.clone(), target.clone()));
                recovered
                    .pending_deletes
                    .insert(id.clone(), Some(cache_error(error)));
            } else if target.keys.is_empty() {
                removed.insert(id.clone());
                continue;
            }
            found[at].2 = Record::Tombstone(target.clone());
        }
        found.retain(|(_, id, _)| !removed.contains(id));
        Ok(())
    }

    /// Moves an entry that a batch record held, and that cannot be used, to
    /// `conflicts/` with its data file, and removes the older record of the
    /// entry. A data file that is not there is left out.
    fn reject(&self, entry: &EntryRecord, why: &str, live: &mut HashSet<RecordId>) {
        let Ok(fresh) = new_id() else {
            live.insert(entry.id.clone());
            error!(
                reason = why,
                "an entry of a batch record in the cache directory is unusable"
            );
            return;
        };
        let conflicts = self.root.join("conflicts");
        let moved = self
            .move_data(&entry.id, &conflicts.join(format!("{fresh}.data")))
            .and_then(|()| sync_dir(&conflicts))
            .and_then(|()| {
                self.write_file(
                    &format!("{fresh}.record"),
                    conflicts.join(format!("{fresh}.record")),
                    &entry.encode(),
                )
            })
            .and_then(|()| ignore_missing(fs::remove_file(self.record_path(&entry.id))));
        match moved {
            Ok(()) => error!(
                moved_to = %fresh,
                reason = why,
                "an entry of a batch record in the cache directory is unusable and was moved to its conflicts directory"
            ),
            Err(e) => {
                live.insert(entry.id.clone());
                error!(
                    reason = why,
                    error = %e,
                    "an entry of a batch record in the cache directory is unusable and could not be moved"
                );
            }
        }
    }

    // An older replacement can still own a target while a newer batch
    // owns the data length. Only the winning record may resize the file.
    fn validate(
        &self,
        entry: &EntryRecord,
        prefix: &str,
    ) -> Result<Option<(File, u64, u64)>, String> {
        if entry.key != join_key(prefix, &entry.path) {
            return Err("the key is not the path below the prefix".to_owned());
        }
        let Some(local) = &entry.local else {
            return Ok(None);
        };
        let file = private_options()
            .read(true)
            .write(true)
            .open(self.data_path(&entry.id))
            .map_err(|e| format!("the data file cannot be opened: {e}"))?;
        let len = file
            .metadata()
            .map_err(|e| format!("the data file cannot be read: {e}"))?
            .len();
        if len < local.present.end() {
            return Err("the data file is shorter than the ranges the record claims".to_owned());
        }
        Ok(Some((file, len, local.len)))
    }

    /// Checks `entry` and, if it has local data, its data file, which is cut or
    /// grown to the length the record gives. Returns the data file with no
    /// descriptor open. `keys` collects the names the entries hold: their keys,
    /// and the marker keys of directories.
    fn revive(
        &self,
        entry: &EntryRecord,
        prefix: &str,
        fold: bool,
        keys: &mut HashSet<Slot>,
    ) -> Result<Option<DataFile>, String> {
        let name = slot(&entry.key, fold);
        if keys.contains(&name) {
            return Err("another record has the same name".to_owned());
        }
        let data = match self.validate(entry, prefix)? {
            None => None,
            Some((file, len, wanted)) => {
                if len != wanted && wanted <= super::parts::MAX_OBJECT_SIZE {
                    file.set_len(wanted)
                        .map_err(|e| format!("the data file cannot be resized: {e}"))?;
                }
                Some(DataFile::reserved(
                    self.data_path(&entry.id),
                    None,
                    self.reservation(),
                ))
            }
        };
        keys.insert(name);
        if entry.is_dir {
            keys.insert(slot(&dir_prefix(&entry.key), fold));
        }
        Ok(data)
    }

    /// Moves the data file of `data_id` and then the record `name` to
    /// `conflicts/`. If the data file cannot be moved, the record stays in
    /// `records/` for this build, and `data_id` is added to `live` so the
    /// data file is kept.
    fn quarantine(
        &self,
        name: &OsStr,
        data_id: Option<&RecordId>,
        why: &str,
        live: &mut HashSet<RecordId>,
    ) {
        let Ok(fresh) = new_id() else {
            live.extend(data_id.cloned());
            error!(record = ?name, reason = why, "a record in the cache directory is unusable");
            return;
        };
        let conflicts = self.root.join("conflicts");
        if let Some(id) = data_id {
            let data = self
                .move_data(id, &conflicts.join(format!("{fresh}.data")))
                .and_then(|()| sync_dir(&conflicts));
            if let Err(e) = data {
                live.insert(id.clone());
                error!(
                    record = ?name,
                    reason = why,
                    error = %e,
                    "a record in the cache directory is unusable and its data file could not be moved; both stay where they are"
                );
                return;
            }
        }
        let moved = fs::rename(
            self.root.join("records").join(name),
            conflicts.join(format!("{fresh}.record")),
        );
        match moved {
            Ok(()) => error!(
                record = ?name,
                moved_to = %fresh,
                reason = why,
                "a record in the cache directory is unusable and was moved to its conflicts directory"
            ),
            Err(e) => error!(
                record = ?name,
                reason = why,
                error = %e,
                "a record in the cache directory is unusable and could not be moved"
            ),
        }
    }
}

/// Notes an entry that came back from its record, with the data file it has
/// if it has local data.
fn revived(
    entry: EntryRecord,
    data: Option<DataFile>,
    exact: &mut HashSet<String>,
    live: &mut HashSet<RecordId>,
    recovered: &mut Recovered,
) {
    if entry.is_dir {
        exact.insert(dir_prefix(&entry.key));
    } else {
        exact.insert(entry.key.clone());
    }
    if data.is_some() {
        live.insert(entry.id.clone());
    }
    recovered.entries.push((entry, data));
}

/// The entries of the batch records that a directory rename wrote, and which
/// of the other records they outdate.
struct Adopted {
    /// The entries to bring back, with their records of their own to be
    /// written.
    entries: Vec<EntryRecord>,
    replaced: HashSet<RecordId>,
}

/// The entries of `batches` that records of their own do not outdate, the
/// newest of each: an entry with a record of its own is not adopted unless the
/// batch has the newer generation, and one with a tombstone record is gone.
fn adopt(
    batches: &[(OsString, RecordId, Record)],
    others: &[(OsString, RecordId, Record)],
) -> Adopted {
    let mut newest: HashMap<&RecordId, Option<u64>> = HashMap::new();
    for (_, id, record) in others {
        newest.insert(
            id,
            match record {
                Record::Entry(entry) => Some(entry.generation),
                _ => None,
            },
        );
    }
    let mut adopted: Vec<EntryRecord> = Vec::new();
    let mut places: HashMap<&RecordId, usize> = HashMap::new();
    for (_, _, batch) in batches {
        let Record::Batch(batch) = batch else {
            continue;
        };
        for member in &batch.members {
            let outdated = match newest.get(&member.id) {
                Some(Some(held)) => *held >= member.generation,
                Some(None) => true,
                None => false,
            };
            if outdated {
                continue;
            }
            match places.entry(&member.id) {
                MapEntry::Occupied(place) => {
                    let held = &mut adopted[*place.get()];
                    if held.generation < member.generation {
                        *held = member.clone();
                    }
                }
                MapEntry::Vacant(place) => {
                    place.insert(adopted.len());
                    adopted.push(member.clone());
                }
            }
        }
    }
    // Even an idle member must outlive every older batch that lists it.
    Adopted {
        replaced: adopted.iter().map(|member| member.id.clone()).collect(),
        entries: adopted,
    }
}

fn deleted_id(name: &OsStr) -> Option<RecordId> {
    RecordId::parse(name.to_str()?.strip_suffix(".deleted")?)
}

fn list_names(dir: &Path) -> io::Result<Vec<OsString>> {
    fs::read_dir(dir)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect()
}

fn ignore_missing(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// The bytes of the file at `path`, which must not be longer than a record.
fn read_capped(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_RECORD_LEN + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RECORD_LEN {
        return Err(io::Error::other("the record is too long"));
    }
    Ok(bytes)
}

/// Makes the entries of `dir` durable.
#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Does nothing: only Unix hosts sync a directory.
#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// Makes the file `probe` and deletes it with POSIX semantics. A data file
/// is deleted while a handle keeps it open, and its name is made again at
/// once, which needs those semantics. Fails where the volume refuses them,
/// as an SMB share does. The file is gone either way.
#[cfg(windows)]
fn check_posix_delete(probe: &Path) -> Result<(), S3Error> {
    use std::os::windows::fs::OpenOptionsExt as _;

    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_READ_ATTRIBUTES};

    use crate::host::{delete_posix, nt_error, refuses_posix};

    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .access_mode(DELETE | FILE_READ_ATTRIBUTES)
        .open(probe)
        .map_err(cache_error)?;
    let Err(status) = delete_posix(&file, false) else {
        return Ok(());
    };
    drop(file);
    let _ = fs::remove_file(probe);
    if refuses_posix(status) {
        Err(S3Error::InvalidArgument(
            "on Windows the cache directory must be on a local NTFS or ReFS volume",
        ))
    } else {
        Err(cache_error(nt_error(status)))
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;
    use crate::s3::object::{Metadata, ObjectHead};
    use crate::s3::ranges::RangeSet;
    use crate::s3::record::{BaseRecord, LocalRecord};
    use crate::tests::util::scratch_dir;

    const WHO: &str = "http://127.0.0.1:9000";

    fn who() -> String {
        identity(WHO, "bucket", "pre/fix", true)
    }

    fn entry(path: &str, local: Option<u64>) -> EntryRecord {
        EntryRecord {
            id: new_id().unwrap(),
            replaces: None,
            is_dir: false,
            path: path.to_owned(),
            key: join_key("pre/fix", path),
            gone: Vec::new(),
            apart: Vec::new(),
            base: Some(BaseRecord {
                key: join_key("pre/fix", path),
                bare: false,
                self_copy: None,
                head: ObjectHead {
                    size: 3,
                    etag: "\"e\"".to_owned(),
                    last_modified: UNIX_EPOCH + Duration::from_secs(5),
                    metadata: Metadata::default(),
                },
            }),
            remote: true,
            local: local.map(|len| LocalRecord {
                len,
                present: std::iter::once(0..len).collect::<RangeSet>(),
            }),
            times: [1, 2, 3, 4],
            attributes: 0,
            generation: 1,
            upload_id: None,
            upload_key: None,
            failed: false,
            meta_pending: local.is_none(),
            marker_pending: false,
        }
    }

    fn store(dir: &CacheDir, record: &EntryRecord, data: Option<&[u8]>) {
        if let Some(bytes) = data {
            let file = dir.create_data(&record.id, 0).unwrap().file().unwrap();
            data::write_all_at(&file, bytes, 0).unwrap();
        }
        dir.write_record(&record.id, &record.encode()).unwrap();
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = list_names(dir)
            .unwrap()
            .into_iter()
            .map(|n| n.to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_new_directory_has_the_layout() {
        let temp = scratch_dir();
        let root = temp.path().join("cache");
        let dir = CacheDir::open(&root, &who()).unwrap();
        assert_eq!(
            names(&root),
            ["conflicts", "data", "identity", "lock", "records", "tmp"]
        );
        assert_eq!(fs::read_to_string(root.join("identity")).unwrap(), who());
        drop(dir);
        CacheDir::open(&root, &who()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_new_directory_and_its_files_are_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let temp = scratch_dir();
        let root = temp.path().join("cache");
        let dir = CacheDir::open(&root, &who()).unwrap();
        let record = entry("f", Some(2));
        store(&dir, &record, Some(b"ab"));
        let mode = |path: PathBuf| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        for sub in ["", "data", "records", "conflicts", "tmp"] {
            assert_eq!(mode(root.join(sub)), 0o700, "{sub:?}");
        }
        for file in ["lock", "identity"] {
            assert_eq!(mode(root.join(file)), 0o600, "{file}");
        }
        assert_eq!(mode(dir.data_path(&record.id)), 0o600);
        assert_eq!(mode(dir.record_path(&record.id)), 0o600);
    }

    #[test]
    fn reclaim_uses_the_entry_record_after_the_batch_finishes() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let file = entry("doc", Some(3));
        let batch = batch(&dir, vec![file.clone()]);
        store(&dir, &file, Some(b"doc"));
        dir.remove_record(&batch).unwrap();
        let tomb = TombstoneRecord {
            id: file.id.clone(),
            keys: vec![file.key.clone()],
            apart: Vec::new(),
        };

        // A failed data removal must put the entry back at its own name.
        let data = dir.data_path(&file.id);
        fs::remove_file(&data).unwrap();
        fs::create_dir(&data).unwrap();
        assert!(dir.reclaim(&tomb, Some(&batch)).is_err());
        assert_eq!(
            fs::read_to_string(dir.record_path(&file.id)).unwrap(),
            file.encode()
        );
        assert!(!dir.deleted_path(&file.id).exists());
        fs::remove_dir(&data).unwrap();
        fs::write(&data, b"doc").unwrap();
        assert!(dir.reclaim(&tomb, Some(&batch)).unwrap().is_none());
        assert!(!data.exists());
        assert!(!dir.deleted_path(&file.id).exists());
        assert_eq!(dir.recover("pre/fix", false).unwrap().tombstones, [tomb]);
    }

    #[cfg(unix)]
    #[test]
    fn a_record_sync_failure_leaves_the_whole_new_record() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let mut record = entry("f", None);
        store(&dir, &record, None);
        record.generation += 1;
        dir.hooks.fail_rename_sync.store(true, Ordering::SeqCst);
        let text = record.encode();
        let error = dir.write_record(&record.id, &text).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EIO));
        assert_eq!(
            fs::read_to_string(dir.record_path(&record.id)).unwrap(),
            text
        );
        assert!(names(&temp.path().join("tmp")).is_empty());
        dir.write_record(&record.id, &text).unwrap();
    }

    #[test]
    fn a_volume_override_applies_only_to_its_cache_directory() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let other = CacheDir::open(&temp.path().join("other"), &who()).unwrap();
        let info = VolumeInfo {
            caller_available_allocation_units: 0,
            actual_available_allocation_units: 3,
            ..VolumeInfo::default()
        };
        *dir.hooks.volume.lock().unwrap() = Some(info.clone());
        assert_eq!(dir.volume_info().unwrap(), info);
        assert_ne!(other.volume_info().unwrap(), info);
        *dir.hooks.volume.lock().unwrap() = None;
        assert_ne!(dir.volume_info().unwrap(), info);
    }

    #[test]
    fn the_volume_of_the_directory_reports_its_size_and_free_space() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let info = dir.volume_info().unwrap();
        assert!(info.total_allocation_units > 0);
        assert!(info.actual_available_allocation_units <= info.total_allocation_units);
        assert!(info.caller_available_allocation_units <= info.total_allocation_units);
        assert!(info.allocation_unit() >= 512);
    }

    #[test]
    fn a_second_backend_cannot_use_a_directory_that_is_in_use() {
        let temp = scratch_dir();
        let first = CacheDir::open(temp.path(), &who()).unwrap();
        assert!(matches!(
            CacheDir::open(temp.path(), &who()),
            Err(S3Error::InvalidArgument(why)) if why.contains("in use")
        ));
        drop(first);
        CacheDir::open(temp.path(), &who()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_is_free_while_a_process_started_meanwhile_holds_a_copy_of_its_lock() {
        use std::io::{Read as _, Write as _};
        use std::os::fd::AsRawFd as _;
        use std::os::unix::process::CommandExt as _;

        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let (mut started, started_tx) = std::io::pipe().unwrap();
        let (go, mut go_tx) = std::io::pipe().unwrap();
        let (started_fd, go_fd, go_tx_fd) =
            (started_tx.as_raw_fd(), go.as_raw_fd(), go_tx.as_raw_fd());
        let spawner = std::thread::spawn(move || {
            let mut command = std::process::Command::new("true");
            // SAFETY: `write`, `close` and `read` may run between fork and
            // exec.
            unsafe {
                command.pre_exec(move || {
                    let byte = 1u8;
                    libc::write(started_fd, (&raw const byte).cast(), 1);
                    libc::close(go_tx_fd);
                    let mut answer = 0u8;
                    libc::read(go_fd, (&raw mut answer).cast(), 1);
                    Ok(())
                });
            }
            let status = command.status();
            drop((started_tx, go));
            status
        });

        // The new process has copies of every descriptor and has not run
        // its program yet.
        started.read_exact(&mut [0u8]).unwrap();
        drop(dir);
        let reopened = CacheDir::open(temp.path(), &who());
        go_tx.write_all(&[1]).unwrap();
        assert!(spawner.join().unwrap().unwrap().success());
        reopened.unwrap();
    }

    #[test]
    fn a_directory_of_another_endpoint_bucket_prefix_or_case_setting_is_refused() {
        let temp = scratch_dir();
        drop(CacheDir::open(temp.path(), &who()).unwrap());
        for other in [
            identity(WHO, "bucket", "pre", true),
            identity(WHO, "bucket", "", true),
            identity(WHO, "other", "pre/fix", true),
            identity("http://127.0.0.1:9001", "bucket", "pre/fix", true),
            identity(WHO, "bucket", "pre/fix", false),
        ] {
            assert!(
                matches!(
                    CacheDir::open(temp.path(), &other),
                    Err(S3Error::InvalidArgument(why)) if why.contains("belongs to another")
                ),
                "{other}"
            );
        }
        CacheDir::open(temp.path(), &who()).unwrap();
    }

    #[test]
    fn an_identity_does_not_run_its_parts_together() {
        assert_ne!(
            identity("a", "b c", "d", true),
            identity("a", "b", "c d", true)
        );
        assert_ne!(
            identity("a", "b", "c/d", true),
            identity("a", "b/c", "d", true)
        );
    }

    #[test]
    fn a_directory_with_files_and_no_identity_is_refused() {
        let temp = scratch_dir();
        drop(CacheDir::open(temp.path(), &who()).unwrap());
        fs::remove_file(temp.path().join("identity")).unwrap();
        fs::write(
            temp.path().join("records").join(new_id().unwrap().as_str()),
            "x",
        )
        .unwrap();
        assert!(matches!(
            CacheDir::open(temp.path(), &who()),
            Err(S3Error::InvalidArgument(why)) if why.contains("no identity")
        ));
    }

    #[test]
    fn open_empties_tmp() {
        let temp = scratch_dir();
        drop(CacheDir::open(temp.path(), &who()).unwrap());
        fs::write(temp.path().join("tmp/left"), "x").unwrap();
        fs::create_dir(temp.path().join("tmp/dir")).unwrap();
        fs::write(temp.path().join("tmp/dir/inner"), "x").unwrap();
        CacheDir::open(temp.path(), &who()).unwrap();
        assert!(names(&temp.path().join("tmp")).is_empty());
    }

    #[test]
    fn a_record_replaces_the_one_before_leaves_no_temp_file_and_can_be_removed_twice() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let id = new_id().unwrap();
        dir.write_record(&id, "one").unwrap();
        dir.write_record(&id, "two").unwrap();
        assert_eq!(fs::read_to_string(dir.record_path(&id)).unwrap(), "two");
        assert!(names(&temp.path().join("tmp")).is_empty());
        dir.remove_record(&id).unwrap();
        dir.remove_record(&id).unwrap();
        assert!(names(&temp.path().join("records")).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn move_staging_cleans_up_on_failure_and_retry() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let id = new_id().unwrap();
        let tmp = temp.path().join("tmp").join(id.as_str());
        let backup = tmp.with_extension("previous");
        fs::create_dir(dir.record_path(&id)).unwrap();
        assert!(dir.install_move(&id, "move").is_err());
        assert!(!tmp.exists());
        fs::remove_dir(dir.record_path(&id)).unwrap();
        fs::write(&backup, "stale").unwrap();
        dir.install_move(&id, "move").unwrap();
        assert!(names(&temp.path().join("tmp")).is_empty());
    }

    #[test]
    fn records_with_their_data_come_back() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let with_data = entry("dir/a.txt", Some(5));
        let without = entry("b.txt", None);
        let tombstone = TombstoneRecord {
            id: new_id().unwrap(),
            keys: vec!["pre/fix/gone".to_owned()],
            apart: Vec::new(),
        };
        store(&dir, &with_data, Some(b"hello"));
        store(&dir, &without, None);
        dir.write_record(&tombstone.id, &tombstone.encode())
            .unwrap();

        let recovered = dir.recover("pre/fix", false).unwrap();
        assert_eq!(recovered.tombstones, [tombstone]);
        assert_eq!(recovered.entries.len(), 2);
        for (record, file) in &recovered.entries {
            if *record == with_data {
                let mut buf = [0u8; 5];
                let file = file.as_ref().unwrap().file().unwrap();
                data::read_full_at(&file, &mut buf, 0).unwrap();
                assert_eq!(&buf, b"hello");
            } else {
                assert_eq!(*record, without);
                assert!(file.is_none());
            }
        }
        assert!(names(&temp.path().join("conflicts")).is_empty());
    }

    fn conflicts(root: &Path) -> Vec<String> {
        names(&root.join("conflicts"))
    }

    #[test]
    fn records_that_do_not_parse_move_to_conflicts() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let records = temp.path().join("records");
        let good = entry("good", None);
        store(&dir, &good, None);

        let garbage = new_id().unwrap();
        fs::write(records.join(garbage.as_str()), b"\xff\x00 not a record").unwrap();
        let empty = new_id().unwrap();
        fs::write(records.join(empty.as_str()), b"").unwrap();
        let cut = entry("cut", Some(3));
        let text = cut.encode();
        fs::write(
            records.join(cut.id.as_str()),
            &text.as_bytes()[..text.len() - 6],
        )
        .unwrap();
        fs::write(records.join("not-an-id"), b"x").unwrap();
        let other = entry("other", None);
        let renamed = new_id().unwrap();
        fs::write(records.join(renamed.as_str()), other.encode()).unwrap();

        let recovered = dir.recover("pre/fix", false).unwrap();
        assert_eq!(recovered.entries.len(), 1);
        assert_eq!(recovered.entries[0].0, good);
        assert_eq!(names(&records), [good.id.to_string()]);
        let moved = conflicts(temp.path());
        assert_eq!(moved.len(), 5, "{moved:?}");
        assert!(moved.iter().all(|n| n.ends_with(".record")), "{moved:?}");
    }

    #[test]
    fn a_damaged_replacement_leaves_the_flushed_target_in_place() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let old = entry("doc", Some(3));
        store(&dir, &old, Some(b"old"));
        let mut moved = entry("doc", Some(3));
        moved.replaces = Some(TombstoneRecord {
            id: old.id.clone(),
            keys: Vec::new(),
            apart: Vec::new(),
        });
        store(&dir, &moved, Some(b"x"));
        let recovered = dir.recover("pre/fix", false).unwrap();
        assert_eq!(recovered.entries.len(), 1);
        assert_eq!(recovered.entries[0].0, old);
        assert_eq!(fs::read(dir.data_path(&old.id)).unwrap(), b"old");
        assert_eq!(conflicts(temp.path()).len(), 2);
    }

    #[test]
    fn a_record_whose_data_is_missing_or_short_moves_to_conflicts_with_its_data() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let missing = entry("missing", Some(10));
        store(&dir, &missing, None);
        let short = entry("short", Some(10));
        store(&dir, &short, Some(b"abc"));
        let long = entry("long", Some(2));
        store(&dir, &long, Some(b"abcdef"));

        let recovered = dir.recover("pre/fix", false).unwrap();
        assert_eq!(recovered.entries.len(), 1);
        assert_eq!(recovered.entries[0].0, long);
        let file = recovered.entries[0].1.as_ref().unwrap().file().unwrap();
        assert_eq!(file.metadata().unwrap().len(), 2, "cut to the record");

        let mut moved = conflicts(temp.path());
        moved.sort();
        assert_eq!(moved.len(), 3, "{moved:?}");
        assert_eq!(moved.iter().filter(|n| n.ends_with(".data")).count(), 1);
        assert_eq!(moved.iter().filter(|n| n.ends_with(".record")).count(), 2);
        let data_file = moved.iter().find(|n| n.ends_with(".data")).unwrap();
        let kept = fs::read(temp.path().join("conflicts").join(data_file)).unwrap();
        assert_eq!(kept, b"abc");
        assert_eq!(names(&temp.path().join("data")), [long.id.to_string()]);
    }

    #[test]
    fn a_data_file_that_has_the_claimed_ranges_is_cut_or_grown_to_the_length() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let mut grown = entry("grown", Some(10));
        grown.local.as_mut().unwrap().present = std::iter::once(0..4).collect();
        store(&dir, &grown, Some(b"abcdef"));

        let recovered = dir.recover("pre/fix", false).unwrap();
        assert_eq!(recovered.entries.len(), 1);
        let file = recovered.entries[0].1.as_ref().unwrap().file().unwrap();
        assert_eq!(file.metadata().unwrap().len(), 10);
        let mut buf = [1u8; 10];
        data::read_full_at(&file, &mut buf, 0).unwrap();
        assert_eq!(&buf[..4], b"abcd");
        assert!(conflicts(temp.path()).is_empty());
    }

    #[test]
    fn data_files_without_a_record_are_removed() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let orphan = new_id().unwrap();
        dir.create_data(&orphan, 4).unwrap();
        let metadata_only = entry("meta", None);
        store(&dir, &metadata_only, None);
        dir.create_data(&metadata_only.id, 4).unwrap();
        let kept = entry("kept", Some(1));
        store(&dir, &kept, Some(b"x"));

        let recovered = dir.recover("pre/fix", false).unwrap();
        assert_eq!(recovered.entries.len(), 2);
        assert_eq!(names(&temp.path().join("data")), [kept.id.to_string()]);
        assert!(conflicts(temp.path()).is_empty());
    }

    #[test]
    fn records_for_names_that_differ_only_in_case_clash_when_case_is_ignored() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        store(&dir, &entry("Name", None), None);
        store(&dir, &entry("name", None), None);
        assert_eq!(dir.recover("pre/fix", false).unwrap().entries.len(), 2);
        let recovered = dir.recover("pre/fix", true).unwrap();
        assert_eq!(recovered.entries.len(), 1);
        assert_eq!(conflicts(temp.path()).len(), 1);
    }

    fn tombstone(dir: &CacheDir, keys: &[&str]) -> TombstoneRecord {
        let record = TombstoneRecord {
            id: new_id().unwrap(),
            keys: keys.iter().map(|key| (*key).to_owned()).collect(),
            apart: Vec::new(),
        };
        dir.write_record(&record.id, &record.encode()).unwrap();
        record
    }

    fn tombstone_keys(recovered: &Recovered) -> Vec<Vec<String>> {
        let mut keys: Vec<Vec<String>> = recovered
            .tombstones
            .iter()
            .map(|tombstone| tombstone.keys.clone())
            .collect();
        keys.sort();
        keys
    }

    #[test]
    fn recovery_prunes_superseded_spellings_from_the_rewritten_tombstone() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        store(&dir, &entry("A", None), None);
        let mut record = tombstone(&dir, &["pre/fix/A", "pre/fix/B"]);
        record.apart.clone_from(&record.keys);
        dir.write_record(&record.id, &record.encode()).unwrap();
        for _ in 0..2 {
            let recovered = dir.recover("pre/fix", true).unwrap();
            assert_eq!(recovered.entries.len(), 1);
            assert_eq!(recovered.tombstones.len(), 1);
            assert_eq!(recovered.tombstones[0].keys, ["pre/fix/B"]);
            assert_eq!(recovered.tombstones[0].apart, ["pre/fix/B"]);
        }
    }

    #[test]
    fn keys_an_entry_holds_are_dropped_from_tombstone_records() {
        for fold in [false, true] {
            let temp = scratch_dir();
            let dir = CacheDir::open(temp.path(), &who()).unwrap();
            store(&dir, &entry("a.txt", None), None);
            store(&dir, &entry("Sub/B.txt", None), None);
            let marked = EntryRecord {
                is_dir: true,
                ..entry("made", None)
            };
            store(&dir, &marked, None);
            let some = tombstone(&dir, &["pre/fix/a.txt", "pre/fix/other"]);
            let cased = tombstone(&dir, &["pre/fix/sub/b.txt"]);
            let all = tombstone(&dir, &["pre/fix/made/", "pre/fix/a.txt/"]);
            let none = tombstone(&dir, &["pre/fix/c.txt"]);

            let recovered = dir.recover("pre/fix", fold).unwrap();
            assert_eq!(recovered.entries.len(), 3);
            let mut expected = vec![
                vec!["pre/fix/a.txt/".to_owned()],
                vec!["pre/fix/c.txt".to_owned()],
                vec!["pre/fix/other".to_owned()],
                vec!["pre/fix/sub/b.txt".to_owned()],
            ];
            expected.sort();
            assert_eq!(tombstone_keys(&recovered), expected, "fold {fold}");

            let on_disk = |id: &RecordId| match fs::read(dir.record_path(id)) {
                Ok(bytes) => Some(Record::decode(&bytes).unwrap()),
                Err(_) => None,
            };
            let keys = |id: &RecordId, keys: &[&str]| {
                Some(Record::Tombstone(TombstoneRecord {
                    id: id.clone(),
                    keys: keys.iter().map(|key| (*key).to_owned()).collect(),
                    apart: Vec::new(),
                }))
            };
            assert_eq!(on_disk(&some.id), keys(&some.id, &["pre/fix/other"]));
            assert_eq!(on_disk(&all.id), keys(&all.id, &["pre/fix/a.txt/"]));
            assert_eq!(on_disk(&none.id), keys(&none.id, &["pre/fix/c.txt"]));
            assert_eq!(
                on_disk(&cased.id),
                keys(&cased.id, &["pre/fix/sub/b.txt"]),
                "keys match as spelled, whatever the names do"
            );
            assert!(conflicts(temp.path()).is_empty());
        }
    }

    #[test]
    fn a_key_to_delete_that_names_a_file_stays_while_a_directory_has_its_name() {
        for fold in [false, true] {
            let temp = scratch_dir();
            let dir = CacheDir::open(temp.path(), &who()).unwrap();
            let made = EntryRecord {
                is_dir: true,
                ..entry("made", None)
            };
            store(&dir, &made, None);
            store(&dir, &entry("kept.txt", None), None);
            let file = tombstone(&dir, &["pre/fix/made"]);
            let marker = tombstone(&dir, &["pre/fix/made/", "pre/fix/kept.txt"]);

            let recovered = dir.recover("pre/fix", fold).unwrap();
            assert_eq!(recovered.entries.len(), 2);
            assert_eq!(
                tombstone_keys(&recovered),
                [vec!["pre/fix/made".to_owned()]],
                "fold {fold}"
            );
            assert!(dir.record_path(&file.id).exists());
            assert!(!dir.record_path(&marker.id).exists());
        }
    }

    #[test]
    fn a_tombstone_record_that_loses_every_key_is_removed() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        store(&dir, &entry("a.txt", None), None);
        let gone = tombstone(&dir, &["pre/fix/a.txt"]);
        let recovered = dir.recover("pre/fix", false).unwrap();
        assert!(recovered.tombstones.is_empty());
        assert!(!dir.record_path(&gone.id).exists());
        assert!(dir.recover("pre/fix", false).unwrap().tombstones.is_empty());
    }

    #[test]
    fn two_tombstone_records_with_a_key_in_common_clash() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        tombstone(&dir, &["pre/fix/a", "pre/fix/b"]);
        tombstone(&dir, &["pre/fix/c", "pre/fix/b"]);
        let recovered = dir.recover("pre/fix", false).unwrap();
        assert_eq!(recovered.tombstones.len(), 1);
        assert_eq!(conflicts(temp.path()).len(), 1);
    }

    #[test]
    fn records_with_a_wrong_key_a_taken_name_or_a_key_outside_the_prefix_move_to_conflicts() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let mut wrong = entry("a", None);
        wrong.key = "elsewhere/a".to_owned();
        store(&dir, &wrong, None);
        let first = entry("same", None);
        store(&dir, &first, None);
        let mut twin = entry("same", None);
        twin.id = RecordId::parse("ffffffffffffffffffffffffffffffff").unwrap();
        store(&dir, &twin, None);
        let outside = TombstoneRecord {
            id: new_id().unwrap(),
            keys: vec!["pre/fix/in".to_owned(), "other/x".to_owned()],
            apart: Vec::new(),
        };
        dir.write_record(&outside.id, &outside.encode()).unwrap();

        let recovered = dir.recover("pre/fix", false).unwrap();
        assert_eq!(recovered.entries.len(), 1);
        assert!(recovered.tombstones.is_empty());
        assert_eq!(conflicts(temp.path()).len(), 3);
    }

    #[test]
    fn a_conflict_takes_the_data_file_and_the_record_under_one_new_id() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let held = entry("held", Some(4));
        store(&dir, &held, Some(b"data"));
        let bare = entry("bare", None);
        store(&dir, &bare, None);

        let fresh = dir.keep_conflict(&held.id).unwrap();
        assert_eq!(
            conflicts(temp.path()),
            [format!("{fresh}.data"), format!("{fresh}.record")]
        );
        let kept = temp.path().join("conflicts").join(format!("{fresh}.data"));
        assert_eq!(fs::read(kept).unwrap(), b"data");
        assert_eq!(names(&temp.path().join("records")), [bare.id.to_string()]);
        assert!(names(&temp.path().join("data")).is_empty());

        let other = dir.keep_conflict(&bare.id).unwrap();
        assert!(conflicts(temp.path()).contains(&format!("{other}.record")));
        assert!(!conflicts(temp.path()).contains(&format!("{other}.data")));
        assert!(names(&temp.path().join("records")).is_empty());
    }

    #[test]
    fn a_conflict_whose_data_file_cannot_be_moved_leaves_both_files_in_place() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let held = entry("held", Some(4));
        store(&dir, &held, Some(b"data"));

        dir.hooks.data_moves.store(1, Ordering::SeqCst);
        assert!(dir.keep_conflict(&held.id).is_err());
        assert_eq!(names(&temp.path().join("records")), [held.id.to_string()]);
        assert_eq!(names(&temp.path().join("data")), [held.id.to_string()]);
        assert!(conflicts(temp.path()).is_empty());

        dir.keep_conflict(&held.id).unwrap();
        assert_eq!(conflicts(temp.path()).len(), 2);
    }

    #[test]
    fn a_record_whose_data_file_cannot_be_moved_stays_with_it_until_the_next_build() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let short = entry("short", Some(10));
        store(&dir, &short, Some(b"abc"));

        dir.hooks.data_moves.store(1, Ordering::SeqCst);
        assert!(dir.recover("pre/fix", false).unwrap().entries.is_empty());
        assert_eq!(names(&temp.path().join("records")), [short.id.to_string()]);
        assert_eq!(names(&temp.path().join("data")), [short.id.to_string()]);
        assert!(conflicts(temp.path()).is_empty());

        assert!(dir.recover("pre/fix", false).unwrap().entries.is_empty());
        assert!(names(&temp.path().join("records")).is_empty());
        assert!(names(&temp.path().join("data")).is_empty());
        let moved = conflicts(temp.path());
        assert_eq!(moved.len(), 2, "{moved:?}");
        let data = moved.iter().find(|n| n.ends_with(".data")).unwrap();
        assert_eq!(
            fs::read(temp.path().join("conflicts").join(data)).unwrap(),
            b"abc"
        );
    }

    #[test]
    fn a_crash_between_the_two_moves_of_a_conflict_keeps_the_data_in_conflicts() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let held = entry("held", Some(4));
        store(&dir, &held, Some(b"data"));
        let moved = temp
            .path()
            .join("conflicts")
            .join(format!("{}.data", new_id().unwrap()));
        fs::rename(dir.data_path(&held.id), &moved).unwrap();

        assert!(dir.recover("pre/fix", false).unwrap().entries.is_empty());
        assert_eq!(fs::read(&moved).unwrap(), b"data");
        assert!(names(&temp.path().join("records")).is_empty());
        let found = conflicts(temp.path());
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found.iter().filter(|n| n.ends_with(".record")).count(), 1);
    }

    /// The record of `old` as a directory rename gives it: another key and the
    /// next generation.
    fn moved(old: &EntryRecord, path: &str) -> EntryRecord {
        EntryRecord {
            path: path.to_owned(),
            key: join_key("pre/fix", path),
            gone: vec![old.key.clone()],
            generation: old.generation + 1,
            ..old.clone()
        }
    }

    fn batch(dir: &CacheDir, members: Vec<EntryRecord>) -> RecordId {
        let record = crate::s3::record::BatchRecord {
            id: new_id().unwrap(),
            members,
        };
        dir.write_record(&record.id, &record.encode()).unwrap();
        record.id
    }

    fn keys_of(recovered: &Recovered) -> Vec<String> {
        let mut found: Vec<String> = recovered
            .entries
            .iter()
            .map(|(record, _)| record.key.clone())
            .collect();
        found.sort();
        found
    }

    #[test]
    fn the_entries_of_a_batch_replace_the_older_records_and_get_records_of_their_own() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let held = entry("old/held.txt", Some(4));
        store(&dir, &held, Some(b"data"));
        let fresh = entry("old/fresh.txt", None);
        let id = batch(
            &dir,
            vec![moved(&held, "new/held.txt"), moved(&fresh, "new/fresh.txt")],
        );

        let recovered = dir.recover("pre/fix", false).unwrap();
        assert_eq!(
            keys_of(&recovered),
            ["pre/fix/new/fresh.txt", "pre/fix/new/held.txt"]
        );
        let with_data = recovered
            .entries
            .iter()
            .find(|(record, _)| record.id == held.id)
            .unwrap();
        assert!(
            with_data.1.is_some(),
            "the data file of the old record is used"
        );
        assert!(!dir.record_path(&id).exists(), "the batch is gone");
        assert!(dir.data_path(&held.id).exists());
        assert_eq!(names(&temp.path().join("records")).len(), 2);
        // The records on disk are the batch's, so a second start sees the same.
        let again = dir.recover("pre/fix", false).unwrap();
        assert_eq!(keys_of(&again), keys_of(&recovered));
    }

    #[test]
    fn a_batch_does_not_outdate_a_record_of_the_same_or_a_later_generation() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let first = entry("old/first.txt", None);
        let second = entry("old/second.txt", None);
        let (moved_first, moved_second) = (
            moved(&first, "new/first.txt"),
            moved(&second, "new/second.txt"),
        );
        batch(&dir, vec![moved_first.clone(), moved_second.clone()]);
        // The first entry was recorded at the generation of the batch, the
        // second changed again after it.
        store(&dir, &moved_first, None);
        let mut later = moved_second.clone();
        later.key = join_key("pre/fix", "later.txt");
        later.path = "later.txt".to_owned();
        later.generation += 5;
        store(&dir, &later, None);

        let recovered = dir.recover("pre/fix", false).unwrap();
        assert_eq!(
            keys_of(&recovered),
            ["pre/fix/later.txt", "pre/fix/new/first.txt"]
        );
        assert_eq!(names(&temp.path().join("records")).len(), 2);
        assert!(conflicts(temp.path()).is_empty());
    }

    #[test]
    fn an_entry_that_became_a_tombstone_after_a_batch_is_not_brought_back() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let gone = entry("old/gone.txt", None);
        let kept = entry("old/kept.txt", None);
        batch(
            &dir,
            vec![moved(&gone, "new/gone.txt"), moved(&kept, "new/kept.txt")],
        );
        let tomb = TombstoneRecord {
            id: gone.id.clone(),
            keys: vec!["pre/fix/old/gone.txt".to_owned()],
            apart: Vec::new(),
        };
        dir.write_record(&tomb.id, &tomb.encode()).unwrap();

        let recovered = dir.recover("pre/fix", false).unwrap();
        assert_eq!(keys_of(&recovered), ["pre/fix/new/kept.txt"]);
        assert_eq!(recovered.tombstones.len(), 1);
        assert_eq!(names(&temp.path().join("records")).len(), 2);
    }

    #[test]
    fn the_newest_batch_gives_an_entry_its_place() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let held = entry("one/f.txt", None);
        let first = moved(&held, "two/f.txt");
        let second = moved(&first, "three/f.txt");
        batch(&dir, vec![first]);
        batch(&dir, vec![second]);
        let recovered = dir.recover("pre/fix", false).unwrap();
        assert_eq!(keys_of(&recovered), ["pre/fix/three/f.txt"]);
        assert_eq!(names(&temp.path().join("records")).len(), 1);
    }

    #[test]
    fn adopted_members_keep_the_order_they_first_appear_in_and_take_the_newest_line() {
        let older: Vec<EntryRecord> = (0..4).map(|i| entry(&format!("f{i}"), None)).collect();
        let newer: Vec<EntryRecord> = older
            .iter()
            .map(|member| moved(member, &format!("g{}", member.path)))
            .collect();
        let ids: Vec<RecordId> = older.iter().map(|member| member.id.clone()).collect();
        let batches: Vec<(OsString, RecordId, Record)> = [older, newer]
            .into_iter()
            .map(|members| {
                let id = new_id().unwrap();
                let record = crate::s3::record::BatchRecord {
                    id: id.clone(),
                    members,
                };
                (OsString::from(id.as_str()), id, Record::Batch(record))
            })
            .collect();

        let adopted = adopt(&batches, &[]);
        let got: Vec<(&RecordId, &str)> = adopted
            .entries
            .iter()
            .map(|member| (&member.id, member.path.as_str()))
            .collect();
        assert_eq!(got.len(), ids.len());
        for (i, (id, path)) in got.into_iter().enumerate() {
            assert_eq!(id, &ids[i]);
            assert_eq!(path, format!("gf{i}"));
        }
    }

    #[test]
    fn a_member_of_a_batch_that_cannot_be_used_moves_to_conflicts_with_its_data() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let broken = entry("old/broken.txt", Some(8));
        let fine = entry("old/fine.txt", None);
        store(&dir, &broken, Some(b"abcd"));
        let mut claims_more = moved(&broken, "new/broken.txt");
        claims_more.local = broken.local.clone();
        batch(&dir, vec![claims_more, moved(&fine, "new/fine.txt")]);
        fs::write(dir.data_path(&broken.id), b"ab").unwrap();

        let recovered = dir.recover("pre/fix", false).unwrap();
        assert_eq!(keys_of(&recovered), ["pre/fix/new/fine.txt"]);
        assert_eq!(conflicts(temp.path()).len(), 2, "its record and its data");
        assert_eq!(names(&temp.path().join("records")).len(), 1);
        assert!(dir.recover("pre/fix", false).unwrap().entries.len() == 1);
        assert_eq!(conflicts(temp.path()).len(), 2);
    }

    #[test]
    fn a_batch_member_with_nothing_left_to_do_is_not_brought_back_and_its_older_record_goes() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let held = entry("old/held.txt", None);
        let kept = entry("old/kept.txt", None);
        store(&dir, &held, None);
        let away = moved(&held, "new/held.txt");
        // Moved back: the base is at the key again and nothing is left.
        let back = EntryRecord {
            path: held.path.clone(),
            key: held.key.clone(),
            gone: Vec::new(),
            generation: away.generation + 1,
            meta_pending: false,
            ..held.clone()
        };
        batch(&dir, vec![away.clone(), moved(&kept, "new/kept.txt")]);
        batch(&dir, vec![back]);

        let recovered = dir.recover("pre/fix", false).unwrap();
        assert_eq!(keys_of(&recovered), ["pre/fix/new/kept.txt"]);
        assert_eq!(names(&temp.path().join("records")).len(), 1);
        assert!(!dir.record_path(&held.id).exists());
        assert!(conflicts(temp.path()).is_empty());
        let again = dir.recover("pre/fix", false).unwrap();
        assert_eq!(keys_of(&again), keys_of(&recovered));
    }

    fn replacement_cache() -> (tempfile::TempDir, bool) {
        let mount = std::env::var_os("SMB_TEST_CACHE_VOLUME");
        let temp = match &mount {
            Some(root) => tempfile::tempdir_in(root).unwrap(),
            None => scratch_dir(),
        };
        (temp, mount.is_some())
    }

    fn fill_cache(dir: &CacheDir) {
        let info = dir.volume_info().unwrap();
        assert_eq!(
            info.total_allocation_units * info.allocation_unit(),
            8 << 20
        );
        let mut padding = File::create(dir.root.join("padding")).unwrap();
        let error = padding.write_all(&vec![1; 8 << 20]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::StorageFull);
    }

    #[test]
    fn replacement_retry_can_use_the_reserve_inode() {
        let (temp, mounted) = replacement_cache();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let mut old = entry("doc", None);
        old.gone.push("pre/fix/previous".into());
        store(&dir, &old, None);
        let target = TombstoneRecord {
            id: old.id,
            keys: old.gone,
            apart: Vec::new(),
        };
        let mut new = entry("doc", None);
        dir.hooks.disk_full.store(true, Ordering::SeqCst);
        dir.hooks.record_write_skips.store(1, Ordering::SeqCst);
        dir.hooks.record_writes.store(1, Ordering::SeqCst);
        dir.replace(&mut new, &target).unwrap();
        assert!(dir.pending.lock().unwrap().is_some());
        dir.restore_reserve();
        if mounted {
            fill_cache(&dir);
        }
        dir.retry_replace(Some(&new.id)).unwrap();
        assert!(dir.pending.lock().unwrap().is_none());
        assert_eq!(
            fs::read_to_string(dir.record_path(&target.id)).unwrap(),
            target.encode()
        );
        drop(dir);
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let recovered = dir.recover("pre/fix", true).unwrap();
        assert_eq!(recovered.tombstones, [target]);
        assert_eq!(keys_of(&recovered), ["pre/fix/doc"]);
    }

    #[test]
    fn replacement_recovery_reclaims_data_on_a_full_volume() {
        let (temp, mounted) = replacement_cache();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let mut old = entry("doc", Some(4096));
        old.gone.push("pre/fix/previous".into());
        store(&dir, &old, Some(&[1; 4096]));
        let target = TombstoneRecord {
            id: old.id.clone(),
            keys: old.gone,
            apart: Vec::new(),
        };
        let mut new = entry("doc", Some(3));
        new.replaces = Some(target.clone());
        store(&dir, &new, Some(b"new"));
        drop(dir);

        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        fs::remove_file(temp.path().join("reserve")).unwrap();
        if mounted {
            fill_cache(&dir);
        } else {
            *dir.hooks.volume.lock().unwrap() = Some(VolumeInfo {
                caller_available_allocation_units: 0,
                ..VolumeInfo::default()
            });
            dir.hooks.disk_full.store(true, Ordering::SeqCst);
            dir.hooks.record_writes.store(1, Ordering::SeqCst);
            let recovered = dir.recover("pre/fix", true).unwrap();
            assert!(recovered.pending_deletes.contains_key(&target.id));
            assert_eq!(recovered.tombstones, std::slice::from_ref(&target));
            assert!(!dir.data_path(&old.id).exists());
        }
        drop(dir);
        for _ in 0..2 {
            let dir = CacheDir::open(temp.path(), &who()).unwrap();
            let recovered = dir.recover("pre/fix", true).unwrap();
            assert_eq!(recovered.tombstones, std::slice::from_ref(&target));
            assert_eq!(keys_of(&recovered), ["pre/fix/doc"]);
            assert_eq!(fs::read(dir.data_path(&new.id)).unwrap(), b"new");
            assert!(!dir.data_path(&old.id).exists());
            assert!(conflicts(temp.path()).is_empty());
        }
    }

    #[test]
    fn recovery_retires_a_replacement_before_replaying_a_shared_delete() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let mut old = entry("doc", None);
        old.gone.push("pre/fix/shared".into());
        store(&dir, &old, None);
        let mut other = entry("other", Some(3));
        other.gone.clone_from(&old.gone);
        store(&dir, &other, Some(b"old"));
        let mut new = entry("doc", Some(3));
        store(&dir, &new, Some(b"new"));
        let target = TombstoneRecord {
            id: old.id.clone(),
            keys: old.gone,
            apart: Vec::new(),
        };
        dir.hooks.disk_full.store(true, Ordering::SeqCst);
        dir.hooks.record_write_skips.store(1, Ordering::SeqCst);
        dir.hooks.record_writes.store(2, Ordering::SeqCst);
        dir.replace(&mut new, &target).unwrap();
        let delete = TombstoneRecord {
            id: other.id.clone(),
            keys: vec![other.key],
            apart: Vec::new(),
        };
        assert!(dir.reclaim(&delete, None).unwrap().is_some());
        drop(dir);
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let recovered = dir.recover("pre/fix", false).unwrap();
        assert!(conflicts(temp.path()).is_empty());
        assert_eq!(recovered.tombstones.len(), 2);
        assert!(recovered.tombstones.contains(&target));
        assert!(recovered.tombstones.contains(&delete));
    }

    #[test]
    fn a_damaged_delete_marker_does_not_replace_a_committed_tombstone() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let saved = tombstone(&dir, &["pre/fix/old"]);
        fs::write(dir.deleted_path(&saved.id), b"broken").unwrap();
        for _ in 0..2 {
            let recovered = dir.recover("pre/fix", false).unwrap();
            assert_eq!(recovered.tombstones, std::slice::from_ref(&saved));
            assert!(!dir.deleted_path(&saved.id).exists());
            assert_eq!(conflicts(temp.path()).len(), 1);
        }
    }

    #[test]
    fn a_damaged_delete_marker_blocks_an_older_batch_across_restarts() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let old = entry("doc", None);
        store(&dir, &old, None);
        let older = batch(&dir, vec![entry("keep", None), moved(&old, "stale")]);
        fs::write(dir.deleted_path(&old.id), b"broken").unwrap();
        dir.hooks.disk_full.store(true, Ordering::SeqCst);
        dir.hooks.record_writes.store(usize::MAX, Ordering::SeqCst);
        let recovered = dir.recover("pre/fix", false).unwrap();
        assert_eq!(keys_of(&recovered), ["pre/fix/keep"]);
        assert!(recovered.tombstones.is_empty());
        assert!(dir.record_path(&older).exists());
        assert!(!dir.deleted_path(&old.id).exists());
        assert_eq!(conflicts(temp.path()).len(), 2);
        drop(dir);

        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let again = dir.recover("pre/fix", false).unwrap();
        assert_eq!(keys_of(&again), ["pre/fix/keep"]);
        assert!(again.tombstones.is_empty());
        assert!(!dir.deleted_path(&old.id).exists());
        assert!(!dir.record_path(&older).exists());
        assert!(!dir.record_path(&old.id).exists());
        assert!(conflicts(temp.path()).iter().any(|name| {
            fs::read(temp.path().join("conflicts").join(name)).unwrap() == b"broken"
        }));
    }

    #[test]
    fn an_unreadable_delete_marker_keeps_its_data_until_both_can_move() {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let id = new_id().unwrap();
        fs::create_dir(dir.deleted_path(&id)).unwrap();
        fs::write(dir.data_path(&id), b"data").unwrap();
        dir.hooks.data_moves.store(1, Ordering::SeqCst);
        assert!(dir.recover("pre/fix", false).unwrap().tombstones.is_empty());
        assert!(dir.deleted_path(&id).is_dir());
        assert_eq!(fs::read(dir.data_path(&id)).unwrap(), b"data");
        assert!(dir.recover("pre/fix", false).unwrap().tombstones.is_empty());
        assert!(!dir.deleted_path(&id).exists());
        assert!(!dir.data_path(&id).exists());
        assert_eq!(conflicts(temp.path()).len(), 2);
    }

    fn recover_idle(own_record: bool) {
        let temp = scratch_dir();
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let mut idle = entry("base", None);
        idle.meta_pending = false;
        let older = batch(&dir, vec![entry("keep", None), moved(&idle, "stale")]);
        idle.generation += 2;
        if own_record {
            store(&dir, &idle, None);
        } else {
            batch(&dir, vec![idle]);
        }
        dir.hooks.disk_full.store(true, Ordering::SeqCst);
        dir.hooks.record_writes.store(usize::MAX, Ordering::SeqCst);
        let recovered = dir.recover("pre/fix", false).unwrap();
        assert!(dir.record_path(&older).exists());
        drop(recovered);
        drop(dir);
        let dir = CacheDir::open(temp.path(), &who()).unwrap();
        let again = dir.recover("pre/fix", false).unwrap();
        assert_eq!(keys_of(&again), ["pre/fix/keep"]);
        assert!(conflicts(temp.path()).is_empty());
    }

    #[test]
    fn recovery_preserves_idle_members_of_a_newer_batch() {
        recover_idle(false);
    }

    #[test]
    fn recovery_preserves_idle_records_over_a_pending_batch() {
        recover_idle(true);
    }
}
