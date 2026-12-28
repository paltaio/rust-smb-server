//! Renaming a file: its entry takes the new key, the old key becomes a key
//! the entry deletes once its content is at the new one, and the entry it
//! replaces, if any, gives its keys up to be deleted.

use std::io;
use std::sync::{Arc, MutexGuard};

use tokio::task::spawn_blocking;
use tracing::warn;

use crate::error::{SmbError, SmbResult};
use crate::path::SmbPath;

use super::backend::Shared;
use super::cache::KeyRead;
use super::data::disk_error;
use super::dirmove::Left;
use super::entry::{Entry, RecordUpdate, Sealed, State};
use super::keys::{RowKind, child_key, dir_prefix, last_name, path_below, slot};
use super::lookup::{Located, Probe};
use super::overlay::{Held, Moving};
use super::record::TombstoneRecord;
use super::retry::Retry;
use super::unlink::{drop_record, supersede};

impl Shared {
    /// Renames the file or directory at `from` to `to`. The change of a file
    /// is local: the only requests are the lookups of the two names and of the
    /// parent of `to`. A directory also lists the keys below it.
    ///
    /// # Errors
    ///
    /// Fails with `Exists` if another file or directory has the name and
    /// `replace` is not set, with `AccessDenied` if `replace` is set and a
    /// directory has the name or a directory is to replace a file, and with
    /// `PathNotFound` if the parent of `to` is not a directory.
    pub(super) async fn rename(
        self: &Arc<Self>,
        from: &SmbPath,
        to: &SmbPath,
        replace: bool,
        expected_source_index: u64,
    ) -> SmbResult<()> {
        self.local()?;
        if from.is_root() || to.is_root() {
            return Err(SmbError::AccessDenied);
        }
        let retry = self.retry();
        let Located::Present(source, from_key) = self.locate_name(from, None, &retry).await? else {
            return Err(SmbError::NotFound);
        };
        if expected_source_index != 0 && source.entry.index != expected_source_index {
            return Err(SmbError::NotFound);
        }
        let parent = self.parent_dir(to, &retry).await?;
        let name = to.file_name().ok_or(SmbError::NameInvalid)?;
        let key = child_key(&parent.key, name)?;
        // A store that ignores case answers a lookup of the new spelling with
        // the directory itself, and the lookup would give the entry that
        // spelling: the name stays that of the directory.
        let fold = self.case_insensitive;
        if source.entry.is_dir() && slot(&key, fold) == slot(&from_key, fold) {
            self.refuse_case_duplicate(&parent.key, &from_key, &key, &retry)
                .await?;
            return self.rename_dir(source, from_key, key, &retry, None).await;
        }
        let mut attempts = 0;
        loop {
            let (target, missing) = match self.locate_name(to, Some(&parent), &retry).await? {
                Located::Missing(read, _) => (None, Some(Arc::new(read))),
                Located::Present(target, _) if Arc::ptr_eq(&target.entry, &source.entry) => {
                    (None, None)
                }
                Located::Present(_, _) if !replace => return Err(SmbError::Exists),
                Located::Present(target, _) if target.entry.is_dir() || source.entry.is_dir() => {
                    return Err(SmbError::AccessDenied);
                }
                Located::Present(target, resolved) => (Some((target, resolved)), None),
            };
            #[cfg(test)]
            super::jobs::pause(&self.jobs.pause_target).await;
            let check = missing.clone();
            let done = if source.entry.is_dir() {
                self.rename_dir(
                    source.another(),
                    from_key.clone(),
                    key.clone(),
                    &retry,
                    missing,
                )
                .await
            } else {
                let (shared, moving, key) = (Arc::clone(self), source.another(), key.clone());
                let from = from_key.clone();
                spawn_blocking(move || {
                    rename_file(&shared, &moving, &from, &key, target, missing.as_deref())
                })
                .await
                .map_err(|e| SmbError::Io(io::Error::other(e)))?
            };
            attempts += 1;
            let stale = check.is_some_and(|read| read.changed());
            if !matches!(done, Err(SmbError::Exists))
                || !(replace || stale)
                || attempts == RENAME_ATTEMPTS
            {
                return done;
            }
        }
    }
}

impl Shared {
    /// Fails with `AccessDenied` if the directory `held` in the directory
    /// `parent` is to get the spelling `key` of its name, which differs in case
    /// only, and the listing of `parent` has a directory of each spelling, the
    /// new one with a marker that is not to be deleted: the store keeps both,
    /// and the rename would mix them.
    async fn refuse_case_duplicate(
        self: &Arc<Self>,
        parent: &str,
        held: &str,
        key: &str,
        retry: &Retry,
    ) -> SmbResult<()> {
        if held == key {
            return Ok(());
        }
        let listing = self.listing(parent, retry, Probe::Claim).await?;
        let is_dir = |name: &str| {
            listing
                .find_exact(name)
                .is_some_and(|row| matches!(row.kind, RowKind::Dir))
        };
        let duplicate = is_dir(last_name(key))
            && is_dir(last_name(held))
            && !self.overlay.to_delete(&dir_prefix(key));
        if duplicate {
            return Err(SmbError::AccessDenied);
        }
        Ok(())
    }
}

/// Maximum attempts when the destination changes during a rename.
const RENAME_ATTEMPTS: u32 = 3;

/// The keys an entry owns to delete after it moves from `old` to `to`:
/// `owned`, and `old` if `old_exists`, less `to`.
pub(super) fn gone_after(owned: &[String], old: &str, old_exists: bool, to: &str) -> Vec<String> {
    let mut gone: Vec<String> = Vec::new();
    for key in owned
        .iter()
        .map(String::as_str)
        .chain(old_exists.then_some(old))
    {
        if key != to && !gone.iter().any(|held| held == key) {
            gone.push(key.to_owned());
        }
    }
    gone
}

/// The ETag the key `to` had when `state`, the entry that held it, was
/// replaced, if the entry knows it. A multipart upload over the key tells its
/// own object from this one. `None` while the entry has a job, which can store
/// a newer version, and when `to` differs from the entry's key in case only.
fn prior_etag(state: &State, to: &str) -> Option<String> {
    if state.job.is_some() || state.key != to {
        return None;
    }
    state.prior.clone()
}

struct Replaced<'a> {
    entry: &'a Arc<Entry>,
    target: TombstoneRecord,
    left: Option<Left>,
    staged_idle: bool,
}

/// The moved entry commits the new name and the fate of the replaced
/// record in one write. Both entries stay locked until the index changes.
fn rename_file(
    shared: &Shared,
    source: &Held,
    from: &str,
    to: &str,
    replaced: Option<(Held, String)>,
    missing: Option<&KeyRead>,
) -> SmbResult<()> {
    let cache = shared.local()?;
    let entry = &source.entry;
    let destination = shared.read_key(to);
    let target = replaced
        .as_ref()
        .map(|(held, key)| (&held.entry, key.as_str()));
    let other = target.map(|(entry, _)| entry);
    let order: Vec<&Arc<Entry>> = std::iter::once(entry).chain(other).collect();
    let _locks = Entry::lock_all(&order);

    let gone = {
        let state = entry.state();
        if state.detached || state.key != from {
            return Err(SmbError::NotFound);
        }
        state.editable()?;
        if state.key == to {
            return Ok(());
        }
        gone_after(&state.gone, &state.key, state.in_bucket(), to)
    };
    let tombs = shared.overlay.lock_tombs();
    let _reserved = shared.overlay.reserve(to, entry, target, missing)?;
    #[cfg(test)]
    super::jobs::pause_blocking(&shared.jobs.pause_reserved);

    let mut replacing = None;
    let (mut prior, mut may_exist) = (None, shared.overlay.tombstoned(to));
    if let Some(x) = other {
        let (id, recorded, batch) = {
            let mut state = x.state();
            state.attached()?;
            prior = prior_etag(&state, to);
            may_exist |= state.in_bucket();
            (
                state.id().map_err(SmbError::Io)?,
                state.recorded,
                state.batch.clone(),
            )
        };
        let moving = Moving {
            entry,
            to,
            gone: &gone,
        };
        let record = shared.overlay.tomb_record(&id, x, Some(moving));
        // A batch can be rewritten or removed independently. Give its
        // member a durable record at its current name before it leaves.
        let staged_idle =
            batch.is_none() && !recorded && !record.keys.is_empty() && !x.state().has_work();
        if batch.is_some() || (!recorded && !record.keys.is_empty()) {
            super::change::persist_locked(shared, x, &tombs)?;
        }
        if record.keys.is_empty() {
            shared
                .overlay
                .before_remove(&tombs, cache, &id)
                .map_err(disk_error)?;
        }
        let left = match batch {
            Some(batch) => batch.cancel(cache, &id)?,
            None => None,
        };
        replacing = Some(Replaced {
            entry: x,
            staged_idle,
            target: record,
            left,
        });
    }

    let target = replacing.as_ref().map(|x| &x.target);
    let moved = match move_record(shared, entry, to, &gone, may_exist, target, &tombs) {
        Ok(moved) => moved,
        Err(e) => {
            if let Some(x) = replacing {
                if let Some(left) = x.left
                    && let Err(error) = shared.overlay.rejoin_batch(cache, left)
                {
                    warn!(%error, "the replaced file keeps its own record outside the batch");
                }
                if x.staged_idle {
                    match shared.overlay.remove_record(&tombs, cache, &x.target.id) {
                        Ok(()) => x.entry.state().settled(),
                        Err(_) => x.entry.state().pending_record = Some(RecordUpdate::Remove),
                    }
                } else if x.entry.state().recorded {
                    super::change::superseded(shared, x.entry, Some(&tombs));
                }
            }
            return Err(e);
        }
    };
    if let Some(x) = &replacing {
        x.entry.state().bump();
    }
    let keys = target.map_or(&[][..], |record| record.keys.as_slice());
    shared.overlay.renamed(
        entry,
        to,
        |state| {
            destination.invalidate();
            state.gone = gone;
            state.may_exist = may_exist;
            state.prior = prior;
            state.bump();
            if let Some(sealed) = moved.sealed {
                state.set_sealed(sealed);
            }
            state.recorded = moved.recorded;
            if moved.recorded && !state.has_work() {
                state.pending_record = Some(RecordUpdate::Remove);
            }
            state.recorded_source = moved.source;
            if moved.left_batch {
                state.batch = None;
            }
        },
        replacing.as_ref().map(|x| (x.entry, keys, &x.target.id)),
    );
    drop(tombs);
    super::change::superseded(shared, entry, None);
    supersede(shared, keys);
    Ok(())
}

/// What the record of a moved entry says.
struct Moved {
    /// What the record seals.
    sealed: Option<Sealed>,
    /// A record is on disk.
    recorded: bool,
    /// The key the record says the content is copied from.
    source: Option<String>,
    /// The entry has left the batch of a directory rename.
    left_batch: bool,
}

/// Writes the record of `entry` as it is with the key `to`, or removes it if
/// the entry would have nothing to keep.
fn move_record(
    shared: &Shared,
    entry: &Arc<Entry>,
    to: &str,
    gone: &[String],
    may_exist: bool,
    target: Option<&TombstoneRecord>,
    tombs: &MutexGuard<'_, ()>,
) -> SmbResult<Moved> {
    let cache = shared.local()?;
    let (record, id, recorded, first, data, batch) = {
        let mut state = entry.state();
        state.attached()?;
        let work = state.local().is_some()
            || state.own.is_some()
            || state.base.as_ref().is_some_and(|base| base.key != to)
            || !gone.is_empty();
        let record = (work || target.is_some())
            .then(|| Entry::record(&mut state, &shared.prefix, shared.built));
        (
            record,
            state.id.clone(),
            state.recorded,
            state.sealed().is_none(),
            state.local().map(|local| Arc::clone(&local.file)),
            state.batch.clone(),
        )
    };
    let Some(record) = record else {
        // The entry has nothing to record: a batch that lists it must not
        // bring its earlier place back.
        drop_record(shared, cache, tombs, batch.as_ref(), id.as_ref(), recorded)?;
        return Ok(Moved {
            sealed: None,
            recorded: false,
            source: None,
            left_batch: batch.is_some(),
        });
    };
    let mut record = record.map_err(SmbError::Io)?;
    record.key = to.to_owned();
    record.path = path_below(&shared.prefix, to);
    record.set_gone(gone);
    record.remote = may_exist;
    record.generation += 1;
    if let Some(data) = data {
        cache.sync_data(&data).map_err(disk_error)?;
        if first {
            cache.sync_data_dir().map_err(disk_error)?;
        }
    }
    if let Some(target) = target {
        let idle = !record.has_work();
        if idle && let Some(batch) = &batch {
            shared
                .overlay
                .before_remove(tombs, cache, &record.id)
                .map_err(disk_error)?;
            super::change::persist_locked(shared, entry, tombs)?;
            batch.cancel(cache, &record.id)?;
        }
        cache.replace(&mut record, target).map_err(disk_error)?;
        if idle {
            let cleanup = shared
                .overlay
                .drop_tombs_held(tombs, cache, std::slice::from_ref(&record.key))
                .and_then(|()| shared.overlay.remove_record(tombs, cache, &record.id));
            if let Err(error) = &cleanup {
                warn!(%error, "the record of a file back at its base could not be removed");
            }
            return Ok(Moved {
                sealed: None,
                recorded: cleanup.is_err(),
                source: None,
                left_batch: batch.is_some(),
            });
        }
    } else {
        cache
            .write_record(&record.id, &record.encode())
            .map_err(disk_error)?;
    }
    let sealed = record.local.as_ref().map(|local| Sealed {
        generation: record.generation,
        len: local.len,
    });
    Ok(Moved {
        sealed,
        recorded: true,
        source: record.source().map(str::to_owned),
        left_batch: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(keys: &[&str]) -> Vec<String> {
        keys.iter().map(|key| (*key).to_owned()).collect()
    }

    #[test]
    fn the_old_key_is_to_be_deleted_when_the_bucket_may_hold_it() {
        assert_eq!(gone_after(&[], "a", true, "b"), keys(&["a"]));
        assert!(gone_after(&[], "a", false, "b").is_empty());
    }

    #[test]
    fn a_chain_of_renames_keeps_the_keys_it_passed_and_not_the_one_it_ends_at() {
        let first = gone_after(&[], "a", true, "b");
        let second = gone_after(&first, "b", false, "c");
        assert_eq!(second, keys(&["a"]));
        let third = gone_after(&second, "c", true, "a");
        assert_eq!(third, keys(&["c"]));
    }

    #[test]
    fn a_key_is_to_be_deleted_once() {
        assert_eq!(
            gone_after(&keys(&["a", "b"]), "b", true, "c"),
            keys(&["a", "b"])
        );
    }

    #[test]
    fn the_etag_a_key_had_is_unknown_while_the_entry_that_held_it_has_a_job() {
        let mut state = State::new("to".to_owned(), false);
        assert_eq!(prior_etag(&state, "to"), None);
        state.prior = Some("\"p\"".to_owned());
        assert_eq!(prior_etag(&state, "to").as_deref(), Some("\"p\""));
        assert_eq!(prior_etag(&state, "TO"), None, "another spelling");
        state.job = Some(crate::s3::retry::Stop::new());
        assert_eq!(prior_etag(&state, "to"), None);
    }
}
