//! What a path names in the store, and the entries of a directory.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout_at};

use crate::backend::FileInfo;
use crate::error::{SmbError, SmbResult};
use crate::path::{SmbPath, is_valid_component};

use super::backend::Shared;
use super::cache::{KeyRead, Known};
use super::client::{ListRequest, MAX_LISTED, Pagination, S3Client};
use super::error::S3Error;
use super::keys::{
    DirListing, ListingBuilder, MAX_KEY_LEN, Row, RowKind, child_key, dir_prefix, join_key,
    last_name, parent_key, path_key,
};
use super::meta;
use super::object::ObjectHead;
use super::overlay::{Held, Lookup};
use super::retry::Retry;
use super::tombs::{Comparison, Variant};

/// A directory found in the store.
#[derive(Debug, Clone)]
pub(super) struct DirRef {
    /// The key of the directory, without the `/` its marker object has. The
    /// root of the share has the prefix of the share.
    pub(super) key: String,
    /// The name as the store spells it; empty for the root.
    pub(super) name: String,
    /// The object that marks the directory, if there is one.
    pub(super) marker: Option<Arc<ObjectHead>>,
}

/// An object found in the store.
#[derive(Debug, Clone)]
pub(super) struct FileRef {
    pub(super) key: String,
    /// The name as the store spells it.
    pub(super) name: String,
    pub(super) head: Arc<ObjectHead>,
}

/// A miss stays registered until the caller claims the name or gives it up.
pub(super) enum Located {
    Present(Held, String),
    Missing(KeyRead, String),
}

#[derive(Clone, Copy)]
pub(super) enum Probe {
    Read,
    Claim,
}

/// What a name resolves to.
#[derive(Debug, Clone)]
pub(super) enum Found {
    Dir(DirRef),
    File(FileRef),
}

impl Found {
    pub(super) fn key(&self) -> &str {
        match self {
            Self::File(file) => &file.key,
            Self::Dir(dir) => &dir.key,
        }
    }

    /// The description of the entry. A directory with no marker object has
    /// the time the backend was built.
    pub(super) fn info(&self, shared: &Shared) -> FileInfo {
        match self {
            Found::File(file) => meta::file_info(&file.name, &file.head),
            Found::Dir(dir) => meta::dir_info(&dir.name, dir.marker.as_deref(), shared.built),
        }
    }
}

impl Shared {
    /// The share root.
    pub(super) fn root(&self) -> DirRef {
        DirRef {
            key: self.prefix.clone(),
            name: String::new(),
            marker: None,
        }
    }

    /// Drops what is cached of the object at `key`, which has changed, and of
    /// the listing of its directory.
    pub(super) fn forget_file(&self, key: &str) {
        let dir = parent_key(key);
        self.cache().forget_file(key, dir);
    }

    /// Drops what is cached of the object at `key`, which the backend
    /// deleted, and its row in the cached listing of its directory. The key
    /// of a directory marker drops the directory row only: a file of the same
    /// name keeps its row. This comes after the store deleted the object and
    /// before the overlay lets go of the key to delete, so a listing made
    /// meanwhile sees the change to its rows.
    pub(super) fn deleted(&self, key: &str) {
        match key.strip_suffix('/') {
            Some(dir_key) => self.cache().deleted_dir(dir_key, parent_key(dir_key)),
            None => self.cache().deleted_file(key, parent_key(key)),
        }
    }

    /// Makes what is cached of the object at `key` `known`, and puts `kind`
    /// as its row in the cached listing of its directory. The directories
    /// above the key are there now, with or without a marker object of their
    /// own: each gets its row in the cached listing of the directory above.
    /// This comes after the store has the object and before the entry that
    /// held it lets go of it, so a listing made meanwhile sees the change to
    /// its rows.
    pub(super) fn remember(&self, key: &str, known: Known, kind: RowKind) {
        let dir = parent_key(key);
        let mut cache = self.cache();
        cache.stored(key, known);
        cache.add_row(
            dir,
            Row {
                name: last_name(key).to_owned(),
                kind,
            },
        );
        cache.add_ancestors(dir, &self.prefix);
    }

    /// Resolves `path`, as far as the bucket and the cache tell. Fails with
    /// `NotFound` when the directory it is in exists and holds no such name,
    /// and with `PathNotFound` when that directory does not exist or is an
    /// object. An object whose key is to be deleted does not resolve, and a
    /// directory that only entries of the overlay below it imply does.
    pub(super) async fn lookup(
        self: &Arc<Self>,
        path: &SmbPath,
        retry: &Retry,
    ) -> SmbResult<Found> {
        match self.resolve(path, retry).await {
            Err(e @ (SmbError::NotFound | SmbError::PathNotFound)) => {
                let key = path_key(&self.prefix, path.components())?;
                if let Some(found) = self.implied(&key) {
                    return Ok(found);
                }
                if matches!(e, SmbError::PathNotFound)
                    && let Some(parent) = path.parent().filter(|parent| !parent.is_root())
                {
                    let dir = parent_key(&key);
                    if self.overlay.spelling(dir).is_some()
                        || self.pending_dir(&parent, dir, retry).await?.is_some()
                    {
                        return Err(SmbError::NotFound);
                    }
                }
                Err(e)
            }
            result => result,
        }
    }

    /// A hold on the entry of the overlay that `path` names: one that holds
    /// changes, else one for what the bucket has there.
    pub(super) async fn locate(self: &Arc<Self>, path: &SmbPath, retry: &Retry) -> SmbResult<Held> {
        match self.locate_name(path, None, retry).await? {
            Located::Present(held, _) => Ok(held),
            Located::Missing(_, _) => Err(SmbError::NotFound),
        }
    }

    pub(super) async fn locate_name(
        self: &Arc<Self>,
        path: &SmbPath,
        parent: Option<&DirRef>,
        retry: &Retry,
    ) -> SmbResult<Located> {
        let key = match parent {
            Some(dir) => child_key(&dir.key, path.file_name().ok_or(SmbError::NameInvalid)?)?,
            None => path_key(&self.prefix, path.components())?,
        };
        for _ in 0..super::retry::FOREGROUND_ATTEMPTS {
            let read = self.read_key(&key);
            let observed = match self.overlay.begin_lookup(&key) {
                Lookup::Pending(held, resolved) => return Ok(Located::Present(held, resolved)),
                Lookup::Store(observed) => observed,
            };
            let result = match parent {
                Some(dir) => {
                    self.lookup_in(dir, last_name(&key), retry, Probe::Claim)
                        .await
                }
                None => self.lookup(path, retry).await,
            };
            let mut found = match result {
                Ok(found) => found,
                Err(SmbError::NotFound | SmbError::PathNotFound) if read.changed() => continue,
                Err(e @ (SmbError::NotFound | SmbError::PathNotFound)) => {
                    if !observed.is_empty() {
                        let resolved;
                        let dir = match parent {
                            Some(parent) => &parent.key,
                            None => {
                                resolved = self.parent_dir(path, retry).await?;
                                &resolved.key
                            }
                        };
                        if let Some((held, name)) = self.overlay.pending_in(dir, &key) {
                            return Ok(Located::Present(held, name));
                        }
                    }
                    return match e {
                        SmbError::NotFound => Ok(Located::Missing(read, key)),
                        _ => Err(e),
                    };
                }
                Err(e) => return Err(e),
            };
            // Keep handles together only when the store confirms an alias.
            if !observed.iter().any(|old| old.key == found.key()) {
                for old in &observed {
                    let (key, name, other) = match &mut found {
                        Found::File(file) => {
                            let Some(other) = old.other_file(&file.key) else {
                                continue;
                            };
                            let comparison = self
                                .compare_objects(other, &file.key, retry)
                                .await
                                .map_err(S3Error::into_smb_error)?;
                            if !matches!(comparison, Comparison::Same(_)) {
                                continue;
                            }
                            (&mut file.key, &mut file.name, other)
                        }
                        Found::Dir(dir) => {
                            let Some(other) = old.other_dir(&dir.key) else {
                                continue;
                            };
                            if !self.same_directory(other, &dir.key, retry).await? {
                                continue;
                            }
                            (&mut dir.key, &mut dir.name, other)
                        }
                    };
                    last_name(other).clone_into(name);
                    other.clone_into(key);
                    break;
                }
            }
            let resolved = found.key().to_owned();
            #[cfg(test)]
            super::jobs::pause(&self.jobs.pause_found).await;
            match self
                .overlay
                .try_take_found(found, &self.ahead, &observed, || read.changed())
            {
                Ok(Some(held)) => return Ok(Located::Present(held, resolved)),
                Ok(None) => continue,
                Err(SmbError::NotFound) => return Ok(Located::Missing(read, key)),
                Err(e) => return Err(e),
            }
        }
        Err(SmbError::Sharing)
    }

    pub(super) async fn same_directory(&self, a: &str, b: &str, retry: &Retry) -> SmbResult<bool> {
        let (a, b) = (dir_prefix(a), dir_prefix(b));
        for prefix in [&a, &b] {
            if self
                .first_key_below(prefix, retry)
                .await
                .map_err(S3Error::into_smb_error)?
                .is_none()
            {
                return Ok(false);
            }
        }
        Ok(matches!(
            self.listed_apart(&a, &b, retry)
                .await
                .map_err(S3Error::into_smb_error)?,
            Comparison::Same(())
        ))
    }

    /// A pending directory can supply a missing name only inside its own parent.
    async fn pending_dir(
        self: &Arc<Self>,
        path: &SmbPath,
        key: &str,
        retry: &Retry,
    ) -> SmbResult<Option<DirRef>> {
        if self.overlay.pending_dir_key(key).is_none() {
            return Ok(None);
        }
        let above = match path.parent().filter(|parent| !parent.is_root()) {
            None => self.prefix.clone(),
            Some(parent) => match self.resolve(&parent, retry).await {
                Ok(Found::Dir(dir)) => dir.key,
                Ok(Found::File(_)) => return Ok(None),
                Err(SmbError::NotFound | SmbError::PathNotFound) => {
                    let Some(above) = self.overlay.spelling(parent_key(key)) else {
                        return Ok(None);
                    };
                    above
                }
                Err(e) => return Err(e),
            },
        };
        Ok(self
            .overlay
            .pending_in(&above, key)
            .and_then(|(held, _)| held.entry.is_dir().then(|| held.entry.state().dir_ref())))
    }

    /// The directory `path` is in, as the bucket spells it. Fails with
    /// `PathNotFound` if it is not a directory.
    pub(super) async fn parent_dir(
        self: &Arc<Self>,
        path: &SmbPath,
        retry: &Retry,
    ) -> SmbResult<DirRef> {
        let parent = path.parent().filter(|parent| !parent.is_root());
        let Some(parent) = parent else {
            return Ok(self.root());
        };
        let key = path_key(&self.prefix, parent.components())?;
        if let Some(entry) = self.overlay.peek(&key) {
            if !entry.is_dir() {
                return Err(SmbError::PathNotFound);
            }
            return Ok(entry.state().dir_ref());
        }
        match self.lookup(&parent, retry).await {
            Ok(Found::Dir(dir)) => {
                if let Some(entry) = self.overlay.peek(&dir.key)
                    && entry.is_dir()
                {
                    return Ok(entry.state().dir_ref());
                }
                // A store can echo the requested prefix under an old spelling
                // while a directory move holds its children under the new one.
                if let Some(other) = self.overlay.pending_dir_key(&dir.key)
                    && other != dir.key
                    && self.same_directory(&dir.key, &other, retry).await?
                    && let Some(entry) = self.overlay.peek(&other)
                    && entry.is_dir()
                {
                    return Ok(entry.state().dir_ref());
                }
                Ok(dir)
            }
            Ok(Found::File(_)) => Err(SmbError::PathNotFound),
            Err(SmbError::NotFound | SmbError::PathNotFound) => self
                .pending_dir(&parent, &key, retry)
                .await?
                .ok_or(SmbError::PathNotFound),
            Err(e) => Err(e),
        }
    }

    /// The directory `key` names if entries of the overlay below it imply it.
    fn implied(&self, key: &str) -> Option<Found> {
        self.overlay.spelling(key).map(|key| {
            Found::Dir(DirRef {
                name: last_name(&key).to_owned(),
                key,
                marker: None,
            })
        })
    }

    /// `found`, unless the overlay has the key of the object to delete. An
    /// object that entries of the overlay are below is the directory they
    /// imply. A directory whose marker key is to be deleted is not there.
    fn visible(&self, found: Found) -> Option<Found> {
        match &found {
            Found::Dir(dir) => (!self.overlay.dir_dead(&dir.key)).then_some(found),
            Found::File(file) if self.overlay.tombstoned(&file.key) => None,
            Found::File(file) => self
                .implied(&file.key)
                .filter(|dir| dir.key() == file.key)
                .or(Some(found)),
        }
    }

    async fn resolve(self: &Arc<Self>, path: &SmbPath, retry: &Retry) -> SmbResult<Found> {
        let components = path.components();
        let Some((name, parents)) = components.split_last() else {
            return Ok(Found::Dir(self.root()));
        };
        let dir = path_key(&self.prefix, parents)?;
        if self.overlay.dead_above(&child_key(&dir, name)?) {
            return if self.case_insensitive {
                self.lookup_folded(parents, name, retry).await
            } else {
                Err(SmbError::PathNotFound)
            };
        }
        if let Some(found) = self.exact(&dir, name, retry, Probe::Read).await? {
            return Ok(found);
        }
        if !self.case_insensitive {
            return Err(self.missing_in(parents, retry).await?);
        }
        // A directory spelled as given is the one the name would be in: any
        // other spelling of it ranks after the exact one.
        let exact_parent = match parents.split_last() {
            None => true,
            Some((parent, above)) => {
                let grandparent = path_key(&self.prefix, above)?;
                let found = self.exact(&grandparent, parent, retry, Probe::Read).await?;
                matches!(found, Some(Found::Dir(_)))
            }
        };
        if exact_parent {
            self.fold_in(&dir, name, retry, Probe::Read).await
        } else {
            self.lookup_folded(parents, name, retry).await
        }
    }

    /// Resolves `name` in `dir`, as [`lookup`](Self::lookup) resolves the last
    /// component of a path. Fails with `NotFound` if there is none.
    pub(super) async fn lookup_in(
        self: &Arc<Self>,
        dir: &DirRef,
        name: &str,
        retry: &Retry,
        probe: Probe,
    ) -> SmbResult<Found> {
        if !is_valid_component(name) {
            return Err(SmbError::NotFound);
        }
        // A literal listing must report the stored spelling. Some stores
        // answer HEAD for every spelling of the same name.
        let found = if self.case_insensitive && matches!(probe, Probe::Read) {
            self.fold_in(&dir.key, name, retry, probe).await
        } else if let Some(found) = self.exact(&dir.key, name, retry, probe).await? {
            Ok(found)
        } else if self.case_insensitive {
            self.fold_in(&dir.key, name, retry, probe).await
        } else {
            Err(SmbError::NotFound)
        };
        match found {
            Err(SmbError::NotFound) => self
                .implied(&child_key(&dir.key, name)?)
                .filter(|found| parent_key(found.key()) == dir.key)
                .ok_or(SmbError::NotFound),
            result => result,
        }
    }

    /// The error for a name that no key spells exactly in the directory
    /// `parents` names, spelled as given: `NotFound` if the directory exists,
    /// else `PathNotFound`.
    async fn missing_in(
        self: &Arc<Self>,
        parents: &[String],
        retry: &Retry,
    ) -> SmbResult<SmbError> {
        let Some((name, above)) = parents.split_last() else {
            return Ok(SmbError::NotFound);
        };
        let dir = path_key(&self.prefix, above)?;
        Ok(match self.exact(&dir, name, retry, Probe::Read).await? {
            Some(Found::Dir(_)) => SmbError::NotFound,
            _ => SmbError::PathNotFound,
        })
    }

    /// Resolves each component through the listing of the directory above it,
    /// with names that differ only in case matching.
    async fn lookup_folded(
        self: &Arc<Self>,
        parents: &[String],
        name: &str,
        retry: &Retry,
    ) -> SmbResult<Found> {
        let mut dir = self.prefix.clone();
        for component in parents {
            let listing = self.listing(&dir, retry, Probe::Read).await?;
            let Some(row) = listing.find_folded(component, |row| {
                row.is_dir() && !self.overlay.dir_dead(&join_key(&dir, &row.name))
            }) else {
                return Err(SmbError::PathNotFound);
            };
            dir = child_key(&dir, &row.name)?;
        }
        self.fold_in(&dir, name, retry, Probe::Read).await
    }

    /// The entry of `dir` named `name` or, failing that, spelled with other
    /// case.
    async fn fold_in(
        self: &Arc<Self>,
        dir: &str,
        name: &str,
        retry: &Retry,
        probe: Probe,
    ) -> SmbResult<Found> {
        let listing = self.listing(dir, retry, probe).await?;
        let Some(row) =
            listing.find_folded(name, |row| self.row_visible(&join_key(dir, &row.name), row))
        else {
            return Err(SmbError::NotFound);
        };
        let key = child_key(dir, &row.name)?;
        let known = self.known_from_row(&key, row, retry, probe).await?;
        found(key, &row.name, known)
            .and_then(|found| self.visible(found))
            .ok_or(SmbError::NotFound)
    }

    fn row_visible(&self, key: &str, row: &Row) -> bool {
        match row.kind {
            RowKind::Dir => !self.overlay.dir_dead(key),
            RowKind::File(_) => !self.overlay.tombstoned(key),
        }
    }

    /// The entry of `dir` named exactly `name`, from what is cached, or else
    /// from the store. `None` if there is no such entry.
    async fn exact(
        self: &Arc<Self>,
        dir: &str,
        name: &str,
        retry: &Retry,
        probe: Probe,
    ) -> SmbResult<Option<Found>> {
        let key = child_key(dir, name)?;
        let now = Instant::now();
        let (known, parent) = {
            let mut cache = self.cache();
            let known = cache.known(&key, now);
            let parent = if known.is_none() {
                cache.listing(dir, now)
            } else {
                None
            };
            (known, parent)
        };
        let known = match (known, parent) {
            (Some(known), _) => known,
            (None, Some(listing)) => match listing.find_exact(name) {
                Some(row) if self.row_visible(&key, row) => {
                    self.known_from_row(&key, row, retry, probe).await?
                }
                // A lookup past a pending delete may have cached this listing
                // before another client added a sibling.
                None if self.case_insensitive && self.overlay.has_hidden_below(dir) => {
                    self.known_from_store(&key, retry, probe).await?
                }
                _ => Known::Missing,
            },
            (None, None) => {
                // The parent listing can still name a live row of the other kind.
                if self.case_insensitive
                    && (self.overlay.tombstoned(&key) || self.overlay.dir_dead(&key))
                {
                    return Ok(None);
                }
                self.known_from_store(&key, retry, probe).await?
            }
        };
        Ok(found(key, name, known).and_then(|found| self.visible(found)))
    }

    /// What the store has at `key`: a HEAD of the key and a listing of the
    /// keys below it go out together, and a directory wins over an object.
    async fn known_from_store(
        self: &Arc<Self>,
        key: &str,
        retry: &Retry,
        probe: Probe,
    ) -> SmbResult<Known> {
        let read = Arc::new(self.read_key(key));
        let prefix = dir_prefix(key);
        let head = self.head_if_any(key, None, &read, retry, probe);
        let (head, first) = tokio::join!(head, self.first_key_below(&prefix, retry));
        let known = match first.map_err(S3Error::into_smb_error)? {
            Some(first) => {
                let marker = if first == prefix {
                    self.head_if_any(&prefix, None, &read, retry, probe)
                        .await
                        .map_err(S3Error::into_smb_error)?
                } else {
                    None
                };
                Known::Dir(marker)
            }
            None => match head.map_err(S3Error::into_smb_error)? {
                Some(head) => Known::File(head),
                None => Known::Missing,
            },
        };
        read.publish(key, known.clone());
        Ok(known)
    }

    /// What the store has at `key` when a listing has named the entry.
    async fn known_from_row(
        self: &Arc<Self>,
        key: &str,
        row: &Row,
        retry: &Retry,
        probe: Probe,
    ) -> SmbResult<Known> {
        let read = Arc::new(self.read_key(key));
        let head = self
            .head_if_any(key, Some(&row.kind), &read, retry, probe)
            .await
            .map_err(S3Error::into_smb_error)?;
        let known = match row.kind {
            RowKind::Dir => Known::Dir(head),
            RowKind::File(_) => head.map_or(Known::Missing, Known::File),
        };
        if matches!(probe, Probe::Claim) || matches!(known, Known::Missing) {
            read.publish(key, known.clone());
        }
        Ok(known)
    }

    pub(super) async fn row_head(
        self: &Arc<Self>,
        key: &str,
        kind: &RowKind,
        retry: &Retry,
    ) -> Result<Option<Arc<ObjectHead>>, S3Error> {
        let read = Arc::new(self.read_key(key));
        self.head_if_any(key, Some(kind), &read, retry, Probe::Read)
            .await
    }

    /// The first key below `prefix`, if there is any.
    async fn first_key_below(
        &self,
        prefix: &str,
        retry: &Retry,
    ) -> Result<Option<String>, S3Error> {
        // A prefix longer than any key has no key below it.
        if prefix.len() > MAX_KEY_LEN {
            return Ok(None);
        }
        let request = ListRequest {
            prefix,
            delimited: false,
            continuation_token: None,
            max_keys: Some(1),
        };
        let page = self.client.list_objects(&request, retry.clone()).await?;
        Ok(page
            .objects
            .into_iter()
            .map(|object| object.key)
            .find(|key| key.starts_with(prefix)))
    }

    /// The description of the object at `key`, or `None` if there is none.
    async fn head_if_any(
        self: &Arc<Self>,
        key: &str,
        kind: Option<&RowKind>,
        read: &Arc<KeyRead>,
        retry: &Retry,
        probe: Probe,
    ) -> Result<Option<Arc<ObjectHead>>, S3Error> {
        let at = if matches!(kind, Some(RowKind::Dir)) {
            dir_prefix(key)
        } else {
            key.to_owned()
        };
        // A collision check must finish independently of earlier browses.
        if matches!(probe, Probe::Claim) {
            return object_head(&self.client, &at, retry.clone()).await;
        }
        let version = match kind {
            Some(RowKind::File(stamp)) => {
                Some((stamp.etag.clone(), stamp.size, stamp.last_modified))
            }
            _ => None,
        };
        let id = HeadKey {
            at: at.clone(),
            version,
            epoch: read.start,
        };
        let fetch = {
            let mut cache = self.cache();
            // Another listing may have filled the cache while this row waited.
            match kind {
                Some(RowKind::Dir) => {
                    if let Some(Known::Dir(marker)) = cache.known(key, Instant::now()) {
                        return Ok(marker);
                    }
                }
                Some(RowKind::File(stamp)) => {
                    if let Some(head) = cache.head_for_row(key, stamp) {
                        return Ok(Some(head));
                    }
                }
                None => {}
            }
            if let Some(fetch) = cache.heads.get(&id).and_then(|(_, fetch)| fetch.upgrade()) {
                fetch
            } else {
                let serial = cache.read_id();
                let pending = Pending::Head(Arc::clone(self), id.clone(), serial);
                let fetch = Arc::new(Flight::new(pending));
                cache.heads.insert(id, (serial, Arc::downgrade(&fetch)));
                fetch
            }
        };
        fetch
            .wait(retry, || {
                let client = self.client.clone();
                let retry = self.shared_retry();
                let object = at;
                let row = kind.map(|_| Arc::clone(read));
                async move {
                    let head = object_head(&client, &object, retry).await?;
                    if let Some(read) = row {
                        if let Some(key) = object.strip_suffix('/') {
                            read.publish(key, Known::Dir(head.clone()));
                        } else if let Some(head) = &head {
                            read.publish(&object, Known::File(Arc::clone(head)));
                        }
                    }
                    Ok(head)
                }
            })
            .await
    }

    /// All the entries of the directory with key `dir`, from the cache if it
    /// has them or else from the store, page by page. A directory with no
    /// keys below it has no entries.
    pub(super) async fn listing(
        self: &Arc<Self>,
        dir: &str,
        retry: &Retry,
        probe: Probe,
    ) -> SmbResult<Arc<DirListing>> {
        Ok(self.listed(dir, retry, probe).await?.rows)
    }

    /// [`listing`](Self::listing), with a note of whether the backend changed
    /// the rows of the directory since the read began. A listing read from the
    /// store is cached with the changes made to the rows meanwhile, unless
    /// they cannot be taken in.
    pub(super) async fn listed(
        self: &Arc<Self>,
        dir: &str,
        retry: &Retry,
        probe: Probe,
    ) -> SmbResult<Listed> {
        let listed = self.read_listing(dir, retry, probe).await?;
        if self.case_insensitive && self.overlay.has_hidden_below(dir) {
            self.distinguish_rows(dir, &listed.rows, retry).await?;
        }
        Ok(listed)
    }

    async fn distinguish_rows(
        self: &Arc<Self>,
        dir: &str,
        listing: &DirListing,
        retry: &Retry,
    ) -> SmbResult<()> {
        let mut distinct = Vec::new();
        for row in listing.rows() {
            let mut key = join_key(dir, &row.name);
            if row.is_dir() {
                key.push('/');
            }
            for (variant, owner) in self.overlay.variants(&key, None) {
                // The same listing can prove distinctness without a HEAD
                // for each twin. Ancestor differences need a separate probe.
                let other = variant.trim_end_matches('/');
                let both = parent_key(other) == dir
                    && listing
                        .find_exact(last_name(other))
                        .is_some_and(|other| other.is_dir() == row.is_dir());
                if both
                    || self
                        .one_object(&variant, &key, retry)
                        .await
                        .map_err(S3Error::into_smb_error)?
                        .is_none()
                {
                    distinct.push(Variant {
                        key: variant,
                        owner,
                        same: false,
                    });
                }
            }
        }
        if !distinct.is_empty() {
            let shared = Arc::clone(self);
            tokio::task::spawn_blocking(move || super::outcome::settle(&shared, distinct))
                .await
                .map_err(|e| SmbError::Io(std::io::Error::other(e)))??;
        }
        Ok(())
    }

    async fn read_listing(
        self: &Arc<Self>,
        dir: &str,
        retry: &Retry,
        probe: Probe,
    ) -> SmbResult<Listed> {
        let read = {
            let mut cache = self.cache();
            // A name claim needs its own probe even when a browse is waiting.
            if matches!(probe, Probe::Read)
                && let Some((id, pending)) = cache.lists.get(dir)
                && !cache.read_changed(*id)
                && let Some(read) = pending.upgrade()
            {
                read
            } else {
                cache.supersede(dir);
                let (id, cached) = cache.begin_read(dir, Instant::now());
                let shared = Arc::clone(self);
                if let Some(rows) = cached {
                    return Ok(Listed {
                        rows,
                        read: Arc::new(Reading {
                            shared,
                            id,
                            flight: None,
                        }),
                    });
                }
                let pending = Pending::List(Arc::clone(self), dir.to_owned(), id);
                let flight = Flight::new(pending);
                let read = Arc::new(Reading {
                    shared,
                    id,
                    flight: Some(flight),
                });
                cache
                    .lists
                    .insert(dir.to_owned(), (id, Arc::downgrade(&read)));
                read
            }
        };
        let flight = read
            .flight
            .as_ref()
            .expect("a cold listing has a store request");
        let rows = flight
            .wait(retry, || {
                let store = Arc::clone(self);
                let key = dir.to_owned();
                let id = read.id;
                async move {
                    let listing = store.fetch_listing(&key).await?;
                    Ok(store.cache().keep_read(id, listing, Instant::now()))
                }
            })
            .await
            .map_err(S3Error::into_smb_error)?;
        Ok(Listed { rows, read })
    }

    // A later waiter can outlive the first without extending the fetch on each arrival.
    fn shared_retry(&self) -> Retry {
        Retry::within(
            self.request_timeout
                .saturating_mul(2)
                .min(Duration::from_hours(1)),
        )
    }

    async fn fetch_listing(&self, dir: &str) -> Result<DirListing, S3Error> {
        let retry = self.shared_retry();
        let prefix = dir_prefix(dir);
        let mut builder = ListingBuilder::new(prefix.clone());
        let mut pages = Pagination::default();
        loop {
            let request = ListRequest {
                prefix: &prefix,
                delimited: true,
                continuation_token: pages.token(),
                max_keys: None,
            };
            let page = self.client.list_objects(&request, retry.clone()).await?;
            builder.add(&page);
            if !pages.advance(page.next_token)? {
                break;
            }
        }
        Ok(builder.finish().unwrap_or_default())
    }

    /// Whether the directory with key `dir` holds nothing: no entry of the
    /// overlay, and no key below it but its marker and the keys to delete.
    /// The store is asked for two keys, and for more when the keys to delete
    /// below the directory could fill the answer.
    pub(super) async fn is_empty(&self, dir: &str, retry: &Retry) -> SmbResult<bool> {
        if self.overlay.spelling(dir).is_some() {
            return Ok(false);
        }
        let prefix = dir_prefix(dir);
        let hidden = self.overlay.hidden_below(&prefix);
        let max_keys = u32::try_from(hidden + 2)
            .unwrap_or(u32::MAX)
            .min(MAX_LISTED);
        let mut pages = Pagination::default();
        loop {
            let request = ListRequest {
                prefix: &prefix,
                delimited: false,
                continuation_token: pages.token(),
                max_keys: Some(max_keys),
            };
            let page = self
                .client
                .list_objects(&request, retry.clone())
                .await
                .map_err(S3Error::into_smb_error)?;
            let stays = page
                .objects
                .iter()
                .any(|object| object.key != prefix && !self.overlay.tombstoned(&object.key));
            if stays {
                return Ok(false);
            }
            if !pages
                .advance(page.next_token)
                .map_err(S3Error::into_smb_error)?
            {
                return Ok(true);
            }
        }
    }
}

/// The rows of a directory. The cache notes the changes the backend makes to
/// them until this is dropped.
pub(super) struct Listed {
    pub(super) rows: Arc<DirListing>,
    read: Arc<Reading>,
}

impl Listed {
    /// Whether the backend changed the rows of the directory since the read of
    /// them began. The rows already show the changes made until the read
    /// ended.
    pub(super) fn changed(&self) -> bool {
        self.read.changed()
    }
}

/// A read of a directory listing, which the cache knows of until this is
/// dropped.
pub(super) struct Reading {
    shared: Arc<Shared>,
    flight: Option<Flight<Arc<DirListing>>>,
    id: u64,
}

impl Reading {
    fn changed(&self) -> bool {
        self.shared.cache().read_changed(self.id)
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        self.shared.cache().end_read(self.id);
    }
}

async fn object_head(
    client: &S3Client,
    key: &str,
    retry: Retry,
) -> Result<Option<Arc<ObjectHead>>, S3Error> {
    match client.head_object(key, retry).await {
        Ok(head) => Ok(Some(Arc::new(head))),
        Err(e) if e.is_no_such_key() => Ok(None),
        Err(e) => Err(e),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct HeadKey {
    at: String,
    version: Option<(String, u64, SystemTime)>,
    epoch: u64,
}

pub(super) type HeadFetch = Flight<Option<Arc<ObjectHead>>>;

// The task drops its registration before waking waiters, including on panic.
// The last waiter also removes it synchronously when cancelling the task.
#[derive(Clone)]
enum Pending {
    List(Arc<Shared>, String, u64),
    Head(Arc<Shared>, HeadKey, u64),
}

impl Drop for Pending {
    fn drop(&mut self) {
        match self {
            Self::List(shared, dir, id) => {
                let mut cache = shared.cache();
                if cache
                    .lists
                    .get(dir)
                    .is_some_and(|(current, _)| current == id)
                {
                    cache.lists.remove(dir);
                }
            }
            Self::Head(shared, key, id) => {
                let mut cache = shared.cache();
                if cache
                    .heads
                    .get(key)
                    .is_some_and(|(current, _)| current == id)
                {
                    cache.heads.remove(key);
                }
            }
        }
    }
}

pub(super) struct Flight<T> {
    pending: Pending,
    task: OnceLock<Fetch<T>>,
}

struct Fetch<T> {
    task: JoinHandle<()>,
    result: watch::Receiver<Result<T, S3Error>>,
}

impl<T: Clone + Send + Sync + 'static> Flight<T> {
    fn new(pending: Pending) -> Self {
        Self {
            pending,
            task: OnceLock::new(),
        }
    }

    async fn wait<F>(&self, retry: &Retry, fetch: impl FnOnce() -> F) -> Result<T, S3Error>
    where
        F: Future<Output = Result<T, S3Error>> + Send + 'static,
    {
        // Spawn outside the cache lock. Shutdown can drop the task immediately.
        let task = self.task.get_or_init(|| {
            let (send, result) = watch::channel(Err(S3Error::Stopped));
            let guard = self.pending.clone();
            let work = fetch();
            let task = tokio::spawn(async move {
                let answer = work.await;
                drop(guard);
                let _ = send.send(answer);
            });
            Fetch { task, result }
        });
        let mut result = task.result.clone();
        match retry {
            Retry::Foreground { deadline } => timeout_at(*deadline, result.changed())
                .await
                .map_err(|_| S3Error::DeadlineExceeded)?,
            Retry::Background { stop } => tokio::select! {
                ready = result.changed() => ready,
                () = stop.stopped() => return Err(S3Error::Stopped),
            },
        }
        .map_err(|_| S3Error::Stopped)?;
        result.borrow().clone()
    }
}

impl<T> Drop for Fetch<T> {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn found(key: String, name: &str, known: Known) -> Option<Found> {
    match known {
        Known::File(head) => Some(Found::File(FileRef {
            key,
            name: name.to_owned(),
            head,
        })),
        Known::Dir(marker) => Some(Found::Dir(DirRef {
            key,
            name: name.to_owned(),
            marker,
        })),
        Known::Missing => None,
    }
}
