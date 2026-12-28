//! Opens of each file on a share, across every connection, keyed by file
//! identity. This holds the state MS-FSA keeps per file or per stream
//! rather than per open: sharing modes (2.1.5.1.2.1, 2.1.5.1.2.2), the
//! delete-pending flags (2.1.5.15.3), byte-range locks (2.1.5.8) and
//! leases (MS-SMB2 3.3.1.4). An open on a named stream is on the file's
//! node with the stream's name. A lease is on one stream, and its grant
//! and breaks count the opens, locks and leases of that stream only
//! (MS-FSA 2.1.1.5 Stream.Oplock).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use tracing::{debug, warn};

use crate::access_mask::{
    DELETE, FILE_APPEND_DATA, FILE_EXECUTE, FILE_READ_DATA, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
    FILE_WRITE_EA,
};
use crate::backend::{FileInfo, OpenIdentity, PathResolution};
use crate::conn::outbound::Outbound;
use crate::error::SmbError;
use crate::ntstatus;
use crate::path::{SmbPath, rebase, same_path};
use crate::proto::messages::change_notify::{
    FILE_ACTION_MODIFIED, FILE_ACTION_REMOVED, FILE_ACTION_REMOVED_STREAM,
    FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_STREAM_NAME,
};
use crate::server::ShareBindings;
use crate::stream::{StreamName, same_stream, stream_error};

use super::durable::DurableTable;
use super::lease::{
    Breaking, Current, FileLease, FileView, Granted, LeaseId, LeaseRequest, LeaseState, OpenView,
    Trigger, break_to, grant, needs_ack, stat_only,
};
use super::leases::{AckWait, BreakWait, GrantGuard, LeaseRef, Notices, break_notification};
use super::watch::Change;

// ShareAccess (MS-SMB2 2.2.13)
pub(crate) const FILE_SHARE_READ: u32 = 0x0000_0001;
pub(crate) const FILE_SHARE_WRITE: u32 = 0x0000_0002;
pub(crate) const FILE_SHARE_DELETE: u32 = 0x0000_0004;

const READ_ACCESS: u32 = FILE_READ_DATA | FILE_EXECUTE;
const WRITE_ACCESS: u32 = FILE_WRITE_DATA | FILE_APPEND_DATA;
/// Access that takes part in the sharing check. An open holding none of
/// these never conflicts.
const SHARED_ACCESS: u32 = READ_ACCESS | WRITE_ACCESS | DELETE;

/// A persistent file ID, a live entry held through close, or the path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum FileKey {
    Index(u64),
    Live(u64),
    Path(String),
}

impl FileKey {
    fn new(file_index: u64, path: &SmbPath, case_sensitive: bool) -> Self {
        if file_index != 0 {
            Self::Index(file_index)
        } else {
            Self::Path(path_key(path, case_sensitive))
        }
    }

    fn opened(
        info: &FileInfo,
        path: &SmbPath,
        case_sensitive: bool,
        identity: Option<&OpenIdentity>,
    ) -> Self {
        match identity {
            Some(id) => Self::Live(id.index),
            None => Self::new(info.file_index, path, case_sensitive),
        }
    }

    /// Only persistent IDs can be compared with directory listings.
    fn file_index(&self) -> u64 {
        match self {
            Self::Index(index) => *index,
            Self::Live(_) | Self::Path(_) => 0,
        }
    }
}

fn path_key(path: &SmbPath, case_sensitive: bool) -> String {
    let joined = path.display_backslash();
    if case_sensitive {
        joined
    } else {
        joined.to_lowercase()
    }
}

/// Access and sharing mode of an open, as CREATE requested them.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Sharing {
    /// Open.GrantedAccess.
    pub access: u32,
    /// ShareAccess of the CREATE request.
    pub share: u32,
}

impl Sharing {
    /// True if this open and `other` cannot both be open on one stream.
    fn conflicts_with(self, other: Sharing) -> bool {
        let denies = |access: u32, share: u32| {
            (access & READ_ACCESS != 0 && share & FILE_SHARE_READ == 0)
                || (access & WRITE_ACCESS != 0 && share & FILE_SHARE_WRITE == 0)
                || (access & DELETE != 0 && share & FILE_SHARE_DELETE == 0)
        };
        self.access & SHARED_ACCESS != 0
            && other.access & SHARED_ACCESS != 0
            && (denies(self.access, other.share) || denies(other.access, self.share))
    }
}

/// Source of [`FileLease::serial`].
static NEXT_LEASE_SERIAL: AtomicU64 = AtomicU64::new(1);

/// Source of [`Breaking::seq`].
static NEXT_BREAK_SEQ: AtomicU64 = AtomicU64::new(1);

/// Files on one share with opens or a removal in progress.
#[derive(Default)]
pub(crate) struct FileTable {
    files: Mutex<Files>,
    next_open: AtomicU64,
    renames: tokio::sync::RwLock<()>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SymlinkKey {
    index: u64,
    parent: Option<u64>,
    name: String,
}

#[derive(Default)]
struct Files {
    case_sensitive: bool,
    nodes: HashMap<FileKey, Arc<FileNode>>,
    // A symlink can stay open across replacement of its referent.
    symlink_opens: HashMap<SymlinkKey, usize>,
    pending_symlinks: HashMap<SymlinkKey, PendingLink>,
    // A move committed but the handle did not report its new ID.
    unconfirmed: HashMap<FileKey, Weak<tokio::sync::RwLock<super::Open>>>,
    creating: HashMap<u64, Creation>,
    // A creator learns the ID only after an open through another name may have closed.
    last_registration: HashMap<u64, u64>,
}

struct Creation {
    link: LinkPath,
    claimed: bool,
    removing: Option<FileKey>,
}

/// Tracks registrations from before the backend create until admission or rollback.
pub(crate) struct CreateClaim<'a> {
    table: &'a FileTable,
    id: u64,
}

impl CreateClaim<'_> {
    fn exclusive(&self, files: &Files, index: u64) -> bool {
        files.creating.get(&self.id).is_some_and(|c| !c.claimed)
            && files
                .last_registration
                .get(&index)
                .is_none_or(|&id| id < self.id)
    }

    /// Reserve the name and ID against registration until the unlink finishes.
    pub(crate) fn reserve_removal(
        &self,
        index: u64,
        case_sensitive: bool,
        stream: Option<&StreamName>,
    ) -> Option<SmbPath> {
        let mut files = self.table.files();
        if !self.exclusive(&files, index) {
            return None;
        }
        let Files {
            nodes, creating, ..
        } = &mut *files;
        let create = creating.get_mut(&self.id)?;
        let key = FileKey::new(index, &create.link.path, case_sensitive);
        if nodes.get(&key).is_some_and(|node| {
            let state = node.state();
            match stream {
                Some(stream) => state.stream_open(stream),
                None => !state.opens.is_empty(),
            }
        }) {
            return None;
        }
        let path = match stream {
            Some(_) => &create.link.path,
            None => create.link.rollback_path(index)?,
        };
        create.removing = Some(key);
        Some(path.clone())
    }
}

impl Drop for CreateClaim<'_> {
    fn drop(&mut self) {
        let mut files = self.table.files();
        files.creating.remove(&self.id);
        if files.creating.is_empty() {
            files.last_registration.clear();
        }
    }
}

pub(super) struct FileNode {
    identity: Option<OpenIdentity>,
    state: Mutex<FileState>,
    /// Held across a read, check and set of the file's extended
    /// attributes, so sets through different opens run one at a time.
    eas: tokio::sync::Mutex<()>,
    overwrite: tokio::sync::Mutex<()>,
    /// Ordinary I/O shares the lock. Setting times or saving and restoring
    /// them around I/O needs exclusive access across all opens.
    times: tokio::sync::RwLock<()>,
}

/// The client spelling stays visible until a rename. The resolved spelling
/// supplies components hidden by a symlink when an ancestor moves.
#[derive(Clone, Default)]
pub(crate) struct LinkPath {
    pub path: SmbPath,
    ancestors: Vec<u64>,
    visible_ancestors: Option<Vec<u64>>,
    traversed_symlinks: Vec<(u64, usize)>,
    resolved: Option<SmbPath>,
    stored_leaf: bool,
    missing_referent: Option<SmbPath>,
    // The open's file ID names the referent. Unlink checks the link itself.
    pub symlink_index: Option<u64>,
}

impl From<&SmbPath> for LinkPath {
    fn from(path: &SmbPath) -> Self {
        Self {
            path: path.clone(),
            ..Self::default()
        }
    }
}

impl LinkPath {
    fn symlink_id(&self) -> Option<u64> {
        self.symlink_index.filter(|&id| id != 0)
    }

    fn symlink_key(&self, case_sensitive: bool) -> Option<SymlinkKey> {
        let index = self.symlink_id()?;
        let parent = self.parent_index();
        let name = match (parent, self.spelling().file_name()) {
            (Some(_), Some(leaf)) if case_sensitive || self.stored_leaf => leaf.to_owned(),
            (Some(_), Some(leaf)) => leaf.to_lowercase(),
            _ => path_key(self.spelling(), case_sensitive),
        };
        Some(SymlinkKey {
            index,
            parent,
            name,
        })
    }

    fn same_entry(&self, other: &Self, case_sensitive: bool) -> bool {
        self.symlink_id() == other.symlink_id() && self.matches(other, case_sensitive)
    }

    pub(crate) fn resolved(path: &SmbPath, result: PathResolution) -> Self {
        Self {
            path: path.clone(),
            ancestors: result.ancestors,
            visible_ancestors: result.visible_ancestors,
            traversed_symlinks: result.traversed_symlinks,
            resolved: result.canonical,
            stored_leaf: result.stored_leaf,
            missing_referent: result.missing_referent,
            symlink_index: result.is_symlink.then_some(result.entry_index),
        }
    }

    // A CREATE can own the new referent, never the link it followed.
    fn rollback_path(&self, index: u64) -> Option<&SmbPath> {
        if self.symlink_index.is_none() {
            return Some(&self.path);
        }
        self.missing_referent.as_ref().filter(|_| index != 0)
    }

    pub(crate) fn spelling(&self) -> &SmbPath {
        self.resolved.as_ref().unwrap_or(&self.path)
    }

    pub(crate) fn notify_ancestors(&self) -> &[u64] {
        self.visible_ancestors.as_deref().unwrap_or(&self.ancestors)
    }

    fn parent_index(&self) -> Option<u64> {
        self.ancestors
            .last()
            .copied()
            .filter(|&id| id != 0)
            .or_else(|| (self.spelling().components().len() == 1).then_some(0))
    }

    // Hard links share a file ID but have separate dispositions.
    pub(crate) fn matches(&self, other: &Self, case_sensitive: bool) -> bool {
        if self.symlink_id().is_some() && other.symlink_id().is_some() {
            return self.symlink_key(case_sensitive) == other.symlink_key(case_sensitive);
        }
        // Two HFS+ links can have client spellings that lowercase identically.
        if self.stored_leaf
            && other.stored_leaf
            && let Some(parent) = self.parent_index()
        {
            return other.parent_index() == Some(parent)
                && self.spelling().file_name() == other.spelling().file_name();
        }
        if same_path(&self.path, &other.path, case_sensitive) {
            return true;
        }
        let (Some(parent), Some(name), Some(other_name)) = (
            self.parent_index(),
            self.spelling().file_name(),
            other.spelling().file_name(),
        ) else {
            return false;
        };
        other.parent_index() == Some(parent)
            && (name == other_name
                || (!case_sensitive && name.to_lowercase() == other_name.to_lowercase()))
    }

    fn rebase_symlinks(&mut self, to: &Self, tail: usize) {
        if self.visible_ancestors.is_some() || to.visible_ancestors.is_some() {
            let ids = self.notify_ancestors();
            let start = ids.len().saturating_sub(tail);
            self.visible_ancestors = Some([to.notify_ancestors(), &ids[start..]].concat());
        }
        let prefix = to.traversed_symlinks.iter().map(|&(id, n)| (id, n + tail));
        self.traversed_symlinks.retain(|&(_, n)| n <= tail);
        self.traversed_symlinks.splice(..0, prefix);
    }

    fn below(&self, dir: &SmbPath, index: u64, case_sensitive: bool) -> bool {
        (index != 0
            && (self.ancestors.contains(&index)
                || self
                    .visible_ancestors
                    .as_ref()
                    .is_some_and(|ids| ids.contains(&index))
                || self.traversed_symlinks.iter().any(|&(id, _)| id == index)))
            || is_below(&self.path, dir, case_sensitive)
    }
}

struct PathChange<'a> {
    from: &'a LinkPath,
    to: &'a LinkPath,
    dir_index: u64,
    directory: bool,
    case_sensitive: bool,
}

impl PathChange<'_> {
    fn rebase(&self, path: &SmbPath, same_entry: bool) -> Option<SmbPath> {
        // A host move can leave an open at the replacement's name.
        if !same_entry && same_path(path, &self.from.path, self.case_sensitive) {
            return None;
        }
        rebase(path, &self.from.path, &self.to.path, self.case_sensitive)
    }

    fn apply(&self, link: &mut LinkPath, same_file: bool) -> bool {
        let same_entry = match self.from.symlink_index {
            Some(index) => link.symlink_index == Some(index),
            None => same_file && link.symlink_index.is_none(),
        };
        if same_entry && link.matches(self.from, self.case_sensitive) {
            *link = self.to.clone();
            if link.symlink_id().is_some() {
                link.stored_leaf |= self.from.stored_leaf;
            }
            return true;
        }
        if !self.directory {
            return false;
        }
        if let Some(id) = self.from.symlink_index.filter(|&id| id != 0)
            && let Some(&(_, remaining)) =
                link.traversed_symlinks.iter().find(|&&(sym, _)| sym == id)
            && remaining < link.path.components().len()
        {
            let components = link.path.components();
            let tail = &components[components.len() - remaining..];
            link.path = self.to.path.with_suffix(tail);
            link.rebase_symlinks(self.to, remaining);
            return true;
        }
        let text = self.rebase(&link.path, same_entry);
        let position = link
            .ancestors
            .iter()
            .position(|&id| self.dir_index != 0 && id == self.dir_index);
        let Some(at) = position else {
            let Some(path) = text else { return false };
            // With a resolved alias the two paths can have different depths.
            let depth = self.from.path.components().len();
            if self.dir_index != 0
                && link.resolved.is_none()
                && depth > 0
                && link.ancestors.get(depth - 1).is_some_and(|&id| id != 0)
            {
                return false;
            }
            // A relative link can leave the moved directory through "..".
            link.path = if self.dir_index != 0 {
                link.traversed_symlinks.clear();
                link.visible_ancestors = None;
                link.resolved.take().unwrap_or(path)
            } else {
                path
            };
            return true;
        };
        let components = link.spelling().components();
        let resolved = (components.len() == link.ancestors.len() + 1)
            .then(|| &components[at + 1..])
            .filter(|tail| !tail.is_empty())
            .map(|tail| self.to.spelling().with_suffix(tail));
        let path = if let Some(path) = text {
            let tail = path.components().len() - self.to.path.components().len();
            link.rebase_symlinks(self.to, tail);
            path
        } else if let Some(path) = &resolved {
            link.traversed_symlinks.clear();
            link.visible_ancestors = None;
            path.clone()
        } else {
            return false;
        };
        link.resolved = resolved.filter(|other| *other != path);
        link.path = path;
        link.ancestors
            .splice(..at, self.to.ancestors.iter().copied());
        true
    }
}

struct PendingLink {
    link: LinkPath,
    is_directory: bool,
    /// The last open owns the removal, even if a parent directory moves.
    closing: Option<u64>,
}

struct PendingStream {
    name: StreamName,
    /// The overwrite that owns this unopened stream until removal finishes.
    overwrite: Option<u64>,
    /// The last stream open's link can differ from the file's first name.
    closing_path: Option<LinkPath>,
}

#[derive(Default)]
pub(crate) struct RenameTarget {
    pub open: bool,
    pub pending: bool,
    pub is_directory: bool,
}

pub(crate) struct ClosingTarget {
    pub link: LinkPath,
    pub index: u64,
    pub is_directory: bool,
    pub pending: bool,
}

impl ClosingTarget {
    pub(crate) fn matches(&self, path: &LinkPath, index: u64, case_sensitive: bool) -> bool {
        self.link.same_entry(path, case_sensitive)
            || (!self.pending && index != 0 && self.index == index)
    }
}

struct Rollback {
    owner: u64,
    removing: bool,
}

struct FileState {
    /// The node holding this state.
    me: Weak<FileNode>,
    key: FileKey,
    /// The name the file was last opened by, moved by renames.
    name: SmbPath,
    is_directory: bool,
    opens: Vec<OpenEntry>,
    rollback: Option<Rollback>,
    case_sensitive: bool,
    pending_links: Vec<PendingLink>,
    /// Named streams marked for deletion, each removed once the last open
    /// on it closes (MS-FSA Stream.IsDeleted).
    deleted_streams: Vec<PendingStream>,
    locks: Vec<RangeLock>,
    /// Leases held by the opens, one per LeaseId.
    leases: Vec<FileLease>,
    /// Counts changes that can unblock an operation waiting on the file: a
    /// lease break that completed, a lock released or an open that left.
    changed: tokio::sync::watch::Sender<u64>,
    /// Counts sets of the file's extended attributes while it is open.
    ea_changes: u64,
}

struct OpenEntry {
    id: u64,
    /// Includes access needed to truncate until the backend finishes.
    sharing: Sharing,
    link: LinkPath,
    /// The named stream the open is on; `None` for the default stream or
    /// the directory.
    stream: Option<StreamName>,
    /// The lease the open holds.
    lease: Option<LeaseId>,
    /// The connection the open belongs to, where breaks of its lease go.
    owner: Weak<Outbound>,
    /// A waiting open blocks write caching but takes no part in other
    /// opens' sharing checks until it passes its own checks again.
    waiting: bool,
    /// Set on a durable open.
    durable: Option<DurableMark>,
}

/// The durable side of an open's entry: where the open is registered,
/// whether it is kept without a connection, and whether a lease break
/// already decided to close it.
#[derive(Debug, Clone)]
pub(crate) struct DurableMark {
    pub table: Weak<DurableTable>,
    pub id: u64,
    pub detached: bool,
    pub doomed: bool,
}

/// A new open, as [`FileRef::register`] enters it.
#[derive(Default)]
pub(crate) struct OpenRequest {
    pub sharing: Sharing,
    /// The named stream to open; `None` for the default stream or the
    /// directory.
    pub stream: Option<StreamName>,
    /// The connection the open belongs to.
    pub owner: Weak<Outbound>,
    /// The lease the CREATE asks for. Its own lease is not broken by the
    /// open (MS-FSA 2.1.4.12.2).
    pub lease: Option<LeaseId>,
    /// The CREATE supersedes or overwrites the file.
    pub overwrite: bool,
    /// The CREATE uses FILE_SUPERSEDE.
    pub supersede: bool,
    /// On a sharing violation, break the handle caching of the leases on
    /// the file so their clients can close the handles they keep open
    /// (MS-FSA 2.1.5.1.2). Without it, a violation still waits while such a
    /// break is in progress.
    pub break_handles: bool,
}

impl OpenRequest {
    fn admission(&self) -> Sharing {
        let implied = match (self.overwrite, self.supersede) {
            (false, _) => 0,
            (true, true) => DELETE,
            (true, false) => FILE_WRITE_DATA,
        };
        Sharing {
            access: self.sharing.access | implied,
            ..self.sharing
        }
    }
}

/// Why [`FileRef::register`] refused an open.
#[derive(Debug)]
pub(crate) struct Refused {
    pub status: u32,
    /// Set when the refusal was a sharing violation that broke handle
    /// caching: once it completes, the open may succeed.
    pub wait: Option<BreakWait>,
}

impl From<u32> for Refused {
    fn from(status: u32) -> Self {
        Self { status, wait: None }
    }
}

#[cfg(test)]
impl From<Sharing> for OpenRequest {
    fn from(sharing: Sharing) -> Self {
        Self {
            sharing,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone)]
struct RangeLock {
    owner: u64,
    /// The stream of the owner, whose locks conflict only with locks and
    /// I/O on the same stream.
    stream: Option<StreamName>,
    offset: u64,
    length: u64,
    exclusive: bool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The leases of a file an operation breaks.
#[derive(Clone, Copy)]
enum On<'a> {
    /// The leases of one stream; `None` is the default stream or the
    /// directory.
    Stream(Option<&'a StreamName>),
    Symlink(&'a LinkPath),
    /// Every lease of the file.
    File,
}

impl On<'_> {
    fn reaches(self, state: &FileState, lease: &FileLease) -> bool {
        match self {
            On::Stream(on) => same_stream(on, lease.stream.as_ref()),
            On::Symlink(link) => {
                lease.stream.is_none()
                    && state
                        .holders(lease.id)
                        .any(|e| e.link.same_entry(link, state.case_sensitive))
            }
            On::File => true,
        }
    }
}

/// MS-FSA 2.1.5.1.2.1: deleting the default stream deletes every stream of
/// the file, so an open that may delete it, `deleter` on the default stream
/// when `on_default`, and an open on any stream of the file that does not
/// share delete access and uses its data or deletes, `other`, exclude each
/// other.
fn blocks_deletion(deleter: Sharing, on_default: bool, other: Sharing) -> bool {
    on_default
        && deleter.access & DELETE != 0
        && other.share & FILE_SHARE_DELETE == 0
        && other.access & SHARED_ACCESS != 0
}

impl OpenEntry {
    /// True if this open and the open `sharing` describes, on `stream`,
    /// cannot both be open on the file: the share modes conflict on one
    /// stream (MS-FSA 2.1.5.1.2.2), or one of them may delete the file
    /// while the other does not allow it (MS-FSA 2.1.5.1.2.1).
    fn conflicts_with(&self, sharing: Sharing, stream: Option<&StreamName>) -> bool {
        (same_stream(self.stream.as_ref(), stream) && self.sharing.conflicts_with(sharing))
            || blocks_deletion(self.sharing, self.stream.is_none(), sharing)
            || blocks_deletion(sharing, stream.is_none(), self.sharing)
    }
}

impl FileNode {
    fn state(&self) -> MutexGuard<'_, FileState> {
        lock(&self.state)
    }

    /// Whether the lease `id` is held on this file.
    pub(super) fn has_lease(&self, id: LeaseId) -> bool {
        self.state().leases.iter().any(|l| l.id == id)
    }

    /// Whether the lease `id` is held on this file, on a stream other than
    /// `stream`.
    pub(super) fn has_lease_off(&self, id: LeaseId, stream: Option<&StreamName>) -> bool {
        self.state()
            .leases
            .iter()
            .any(|l| l.id == id && !same_stream(l.stream.as_ref(), stream))
    }

    /// The names and streams of the opens holding the lease `id`, or
    /// `None` when the lease is not held on this file.
    pub(super) fn lease_names(&self, id: LeaseId) -> Option<Vec<(SmbPath, Option<StreamName>)>> {
        let state = self.state();
        state.leases.iter().any(|l| l.id == id).then(|| {
            state
                .holders(id)
                .map(|e| (e.link.path.clone(), e.stream.clone()))
                .collect()
        })
    }

    /// MS-SMB2 3.3.5.22.2: completes the break of the lease `id` with the
    /// state `bits` the client acknowledged, and returns that state. When a
    /// later trigger needs less than that, the lease breaks on at once.
    /// Fails with STATUS_OBJECT_NAME_NOT_FOUND when the lease is not held
    /// here, STATUS_UNSUCCESSFUL when no break is in progress and
    /// STATUS_REQUEST_NOT_ACCEPTED when the state is not within the one
    /// notified.
    pub(super) fn acknowledge(&self, id: LeaseId, bits: u32) -> Result<(LeaseState, Notices), u32> {
        let mut state = self.state();
        let at = state
            .leases
            .iter()
            .position(|l| l.id == id)
            .ok_or(ntstatus::STATUS_OBJECT_NAME_NOT_FOUND)?;
        let lease = &mut state.leases[at];
        let breaking = lease
            .breaking
            .as_ref()
            .ok_or(ntstatus::STATUS_UNSUCCESSFUL)?;
        if bits & !breaking.to.bits() != 0 {
            return Err(ntstatus::STATUS_REQUEST_NOT_ACCEPTED);
        }
        let required = breaking.required;
        let acked = LeaseState::from_bits(bits);
        lease.breaking = None;
        lease.state = acked;
        debug!(key = ?id.key, state = ?acked, "lease break acknowledged");
        let mut notices = Notices::default();
        if !required.contains(acked) {
            state.start_break(at, acked.and(required), &mut notices);
        }
        let doomed = state.doom_uncovered(id);
        notices.close(doomed);
        state.bump();
        Ok((acked, notices))
    }

    /// Ends the break `seq` of the lease `id` with NONE, when it is still in
    /// progress: the client did not acknowledge in time (MS-SMB2 3.3.6.5),
    /// or no connection took the notification (MS-SMB2 3.3.4.7). Returns the
    /// closes of the opens kept for reconnect under the lease, which can no
    /// longer be taken back.
    pub(super) fn drop_break(&self, id: LeaseId, seq: u64) -> Notices {
        let mut state = self.state();
        let mut notices = Notices::default();
        let Some(lease) = state
            .leases
            .iter_mut()
            .find(|l| l.id == id && l.breaking.as_ref().is_some_and(|b| b.seq == seq))
        else {
            return notices;
        };
        lease.breaking = None;
        lease.state = LeaseState::NONE;
        debug!(key = ?id.key, "lease break not acknowledged; lease dropped to none");
        let doomed = state.doom_uncovered(id);
        notices.close(doomed);
        state.bump();
        notices
    }

    /// Keeps `timer` as the acknowledgment timer of the break `seq` of the
    /// lease `id`, or stops it when that break is over.
    pub(super) fn set_timer(&self, id: LeaseId, seq: u64, timer: tokio::task::AbortHandle) {
        let mut state = self.state();
        let breaking = state
            .leases
            .iter_mut()
            .find(|l| l.id == id)
            .and_then(|l| l.breaking.as_mut())
            .filter(|b| b.seq == seq);
        match breaking {
            Some(breaking) => {
                breaking.timer = Some(timer);
                state.bump();
            }
            None => timer.abort(),
        }
    }

    /// Ends one CREATE response's hold on the lease `id` created as
    /// `serial`, and returns the break notification held back for it once
    /// no response is pending. The notification goes first to `sender`,
    /// whose response was just queued, so it follows that response on the
    /// same connection. A hold on a lease that has since ended does nothing.
    pub(super) fn end_grant(&self, id: LeaseId, serial: u64, sender: &Weak<Outbound>) -> Notices {
        let mut state = self.state();
        let me = state.me.clone();
        let mut notices = Notices::default();
        let Some(lease) = state
            .leases
            .iter_mut()
            .find(|l| l.id == id && l.serial == serial)
        else {
            return notices;
        };
        lease.grants_in_flight -= 1;
        if lease.grants_in_flight == 0
            && let Some(bytes) = lease.unsent.take()
        {
            let ack = lease.breaking.as_ref().map(|b| AckWait {
                node: me,
                id,
                seq: b.seq,
            });
            if state.held_only_detached(id) {
                let doomed = state.doom_detached(id, |_| true);
                notices.close(doomed);
                return notices;
            }
            let mut owners = state.owners(id);
            if let Some(at) = owners.iter().position(|o| o.ptr_eq(sender)) {
                owners[..=at].rotate_right(1);
            }
            notices.push(bytes, owners, ack);
        }
        notices
    }
}

impl FileState {
    /// A pending link or stream refuses new opens. Sharing checks still
    /// cover the whole file, except waiting CREATEs.
    fn admit(
        &self,
        path: &LinkPath,
        sharing: Sharing,
        stream: Option<&StreamName>,
    ) -> Result<(), u32> {
        if self.rollback.as_ref().is_some_and(|r| r.removing)
            || self.link_deleted(path)
            || stream.is_some_and(|s| self.stream_deleted(s))
        {
            return Err(ntstatus::STATUS_DELETE_PENDING);
        }
        if self
            .opens
            .iter()
            .any(|e| !e.waiting && e.conflicts_with(sharing, stream))
        {
            return Err(ntstatus::STATUS_SHARING_VIOLATION);
        }
        Ok(())
    }

    #[cfg(test)]
    fn open_at(&self, path: &SmbPath, case_sensitive: bool) -> bool {
        self.opens
            .iter()
            .any(|entry| same_path(&entry.link.path, path, case_sensitive))
    }

    // A final symlink shares the node of its referent, but a rename
    // replaces the link itself. Sibling hard links share the entry ID.
    fn same_rename_entry(&self, source: &FileRef, path: &LinkPath, index: u64) -> bool {
        let Some(entry) = self.entry(source.id) else {
            return false;
        };
        if let Some(id) = path.symlink_id() {
            return entry.link.symlink_id() == Some(id);
        }
        if index == 0 {
            return entry.link.matches(path, self.case_sensitive);
        }
        let source_id = entry.link.symlink_index.unwrap_or(self.key.file_index());
        source_id == index
    }

    fn open_target(&self, path: &LinkPath, index: u64, source: &FileRef) -> bool {
        let same_file = self.key == FileKey::Index(index);
        self.opens.iter().any(|entry| {
            entry.id != source.id && (same_file || entry.link.same_entry(path, self.case_sensitive))
        })
    }

    fn link_deleted(&self, path: &LinkPath) -> bool {
        self.pending_links
            .iter()
            .any(|pending| pending.link.same_entry(path, self.case_sensitive))
    }

    fn mark_link(&mut self, link: LinkPath) {
        if !self.link_deleted(&link) {
            self.pending_links.push(PendingLink {
                link,
                is_directory: self.is_directory,
                closing: None,
            });
        }
    }

    fn mark_delete(
        &mut self,
        link: LinkPath,
        stream: Option<StreamName>,
        lease: Option<LeaseId>,
    ) -> Notices {
        let mut notices = self
            .break_for(Trigger::Handle, lease, On::Stream(stream.as_ref()))
            .0;
        if let Some(stream) = stream {
            self.mark_stream(stream);
        } else {
            self.mark_link(link);
            notices.close(self.doom_kept_on_streams(true, None));
        }
        notices
    }

    fn link_open(&self, path: &LinkPath) -> bool {
        self.opens
            .iter()
            .any(|entry| entry.link.same_entry(path, self.case_sensitive))
    }

    fn rename_links(&mut self, change: &PathChange, same_file: bool) {
        let mut moved = false;
        for pending in &mut self.pending_links {
            moved |= change.apply(&mut pending.link, same_file);
        }
        if moved && self.pending_links.len() > 1 {
            // Only marks on the destination can merge in a rename.
            let matches = |p: &PendingLink| p.link.same_entry(change.to, change.case_sensitive);
            if let Some(first) = self.pending_links.iter().position(matches) {
                let mut owner = self.pending_links[first].closing;
                for duplicate in self.pending_links.extract_if(first + 1.., |p| matches(p)) {
                    owner = owner.or(duplicate.closing);
                }
                self.pending_links[first].closing = owner;
            }
        }
    }

    /// A rename over a sibling hard link can bring opens to the link
    /// while the last close waits. Leave its mark for their last close.
    fn closing_link(&mut self, owner: u64) -> Option<usize> {
        let at = self
            .pending_links
            .iter()
            .position(|link| link.closing == Some(owner))?;
        if self.link_open(&self.pending_links[at].link) {
            self.pending_links[at].closing = None;
            return None;
        }
        Some(at)
    }

    fn unused(&self) -> bool {
        self.opens.is_empty() && self.pending_links.is_empty() && self.deleted_streams.is_empty()
    }

    /// Whether the named stream `stream` is marked for deletion.
    fn stream_deleted(&self, stream: &StreamName) -> bool {
        self.deleted_streams.iter().any(|s| s.name.matches(stream))
    }

    fn mark_stream(&mut self, name: StreamName) {
        if !self.stream_deleted(&name) {
            self.deleted_streams.push(PendingStream {
                name,
                closing_path: None,
                overwrite: None,
            });
        }
    }

    /// Whether an open is on the named stream `stream`.
    fn stream_open(&self, stream: &StreamName) -> bool {
        self.opens
            .iter()
            .any(|e| e.stream.as_ref().is_some_and(|s| s.matches(stream)))
    }

    fn entry(&self, id: u64) -> Option<&OpenEntry> {
        self.opens.iter().find(|e| e.id == id)
    }

    /// The stream the lease `id` is on, `None` when it is not held here.
    fn lease_stream(&self, id: LeaseId) -> Option<Option<&StreamName>> {
        self.leases
            .iter()
            .find(|l| l.id == id)
            .map(|l| l.stream.as_ref())
    }

    /// The opens holding the lease `id`: those with its key on its stream.
    /// A CREATE with the key on another stream of the file holds nothing,
    /// and its grant fails.
    fn holders(&self, id: LeaseId) -> impl Iterator<Item = &OpenEntry> {
        let stream = self.lease_stream(id);
        self.opens.iter().filter(move |e| {
            e.lease == Some(id) && stream.is_some_and(|s| same_stream(e.stream.as_ref(), s))
        })
    }

    /// The connections of the opens holding the lease `id`, each once, in
    /// open order: where a break of the lease may go (MS-SMB2 3.3.4.7).
    fn owners(&self, id: LeaseId) -> Vec<Weak<Outbound>> {
        let mut owners: Vec<Weak<Outbound>> = Vec::new();
        for entry in self.holders(id) {
            if !owners.iter().any(|o| o.ptr_eq(&entry.owner)) {
                owners.push(entry.owner.clone());
            }
        }
        owners
    }

    fn break_others(&mut self, id: u64, trigger: Trigger) -> Notices {
        let Some(entry) = self.entry(id) else {
            return Notices::default();
        };
        let (exempt, stream) = (entry.lease, entry.stream.clone());
        self.break_for(trigger, exempt, On::Stream(stream.as_ref()))
            .0
    }

    /// Breaks every lease `on` reaches but `exempt` that `trigger`
    /// conflicts with (MS-FSA 2.1.4.12, MS-SMB2 3.3.4.7). Returns the
    /// notifications to send once the file is unlocked, and whether the
    /// operation has to wait for a break to complete. A lease already
    /// breaking gets no second notification: what the server needs is
    /// lowered instead, and the acknowledgment breaks on to it.
    fn break_for(
        &mut self,
        trigger: Trigger,
        exempt: Option<LeaseId>,
        on: On<'_>,
    ) -> (Notices, bool) {
        let mut notices = Notices::default();
        let mut wait = false;
        for at in 0..self.leases.len() {
            if Some(self.leases[at].id) == exempt || !on.reaches(self, &self.leases[at]) {
                continue;
            }
            let lease = &mut self.leases[at];
            let Some(to) = break_to(trigger, lease.state) else {
                continue;
            };
            wait |= to.wait;
            match &mut lease.breaking {
                Some(breaking) => breaking.required = breaking.required.and(to.to),
                None => self.start_break(at, to.to, &mut notices),
            }
        }
        (notices, wait)
    }

    /// Breaks the lease at `at` to `to`. A read lease drops at once; one
    /// caching more keeps its state until the client acknowledges, the
    /// acknowledgment times out, or no connection takes the notification.
    /// A notification for a lease whose grant is not yet sent waits for it.
    ///
    /// A lease held only by opens kept for reconnect has no connection to
    /// take the notification: those opens are closed instead (MS-SMB2
    /// 3.3.4.7), and the break completes when the last of them leaves the
    /// file. That includes a break that keeps handle caching, for which no
    /// other connection of the same client is tried.
    fn start_break(&mut self, at: usize, to: LeaseState, notices: &mut Notices) {
        let id = self.leases[at].id;
        let orphaned = self.held_only_detached(id);
        let lease = &mut self.leases[at];
        let from = lease.state;
        let ack = needs_ack(from);
        let mut wait = None;
        if ack {
            lease.bump_epoch();
            let seq = NEXT_BREAK_SEQ.fetch_add(1, Ordering::Relaxed);
            lease.breaking = Some(Breaking {
                to,
                required: to,
                seq,
                timer: None,
            });
            wait = Some(AckWait {
                node: self.me.clone(),
                id: lease.id,
                seq,
            });
        } else {
            lease.set_state(to);
        }
        debug!(key = ?lease.id.key, ?from, ?to, ack, "lease broken");
        if orphaned && lease.grants_in_flight == 0 {
            let doomed = self.doom_detached(id, |_| true);
            notices.close(doomed);
            return;
        }
        let bytes = break_notification(lease, from, to, ack);
        if lease.grants_in_flight > 0 {
            lease.unsent = Some(bytes);
        } else {
            notices.push(bytes, self.owners(id), wait);
        }
    }

    /// Whether the lease `id` is held, and only by opens kept for reconnect.
    fn held_only_detached(&self, id: LeaseId) -> bool {
        let mut holders = self.holders(id).peekable();
        holders.peek().is_some() && holders.all(|e| e.durable.as_ref().is_some_and(|d| d.detached))
    }

    /// Marks the opens kept for reconnect under the lease `id` that the
    /// lease no longer covers to be closed: every one once it stops caching
    /// handles, and the ones holding byte-range locks once it stops caching
    /// writes. MS-SMB2 3.3.7.1 keeps no others, and a lock left behind would
    /// block other clients' reads and writes, which break nothing.
    fn doom_uncovered(&mut self, id: LeaseId) -> Vec<DurableMark> {
        let state = self
            .leases
            .iter()
            .find(|l| l.id == id)
            .map_or(LeaseState::NONE, |l| l.state);
        if !state.contains(LeaseState::H) {
            return self.doom_detached(id, |_| true);
        }
        if state.contains(LeaseState::W) {
            return Vec::new();
        }
        let locked: Vec<u64> = self.locks.iter().map(|l| l.owner).collect();
        self.doom_detached(id, |open| locked.contains(&open.id))
    }

    /// Marks the opens kept for reconnect under the lease `id` that `pick`
    /// accepts to be closed, and returns the ones not marked
    /// before.
    fn doom_detached(
        &mut self,
        id: LeaseId,
        pick: impl Fn(&OpenEntry) -> bool,
    ) -> Vec<DurableMark> {
        let mut doomed = Vec::new();
        let Some(stream) = self.lease_stream(id).map(|s| s.cloned()) else {
            return doomed;
        };
        let holds =
            |e: &OpenEntry| e.lease == Some(id) && same_stream(e.stream.as_ref(), stream.as_ref());
        for entry in self.opens.iter_mut().filter(|e| holds(e)) {
            if !pick(entry) {
                continue;
            }
            if let Some(mark) = entry.durable.as_mut().filter(|d| d.detached && !d.doomed) {
                mark.doomed = true;
                doomed.push(mark.clone());
            }
        }
        doomed
    }

    /// Marks the opens kept for reconnect under the leases of the file's
    /// named streams to be closed, with `alone` only those whose lease no
    /// connected open holds, and returns the ones not marked before.
    fn doom_kept_on_streams(
        &mut self,
        alone: bool,
        symlink: Option<&LinkPath>,
    ) -> Vec<DurableMark> {
        let ids: Vec<LeaseId> = self
            .leases
            .iter()
            .filter(|l| l.stream.is_some() && (!alone || self.held_only_detached(l.id)))
            .map(|l| l.id)
            .collect();
        let case_sensitive = self.case_sensitive;
        ids.into_iter()
            .flat_map(|id| {
                self.doom_detached(id, |e| {
                    symlink.is_none_or(|link| e.link.same_entry(link, case_sensitive))
                })
            })
            .collect()
    }

    /// Whether a lease `on` reaches other than `exempt` still caches
    /// handles while a break of it is in progress.
    fn handle_break_pending(&self, exempt: Option<LeaseId>, on: On<'_>) -> bool {
        self.leases.iter().any(|l| {
            Some(l.id) != exempt
                && on.reaches(self, l)
                && l.breaking.is_some()
                && l.state.contains(LeaseState::H)
        })
    }

    fn write_break_wait(&self, entry: &OpenEntry) -> Option<BreakWait> {
        self.leases
            .iter()
            .any(|l| {
                Some(l.id) != entry.lease
                    && same_stream(l.stream.as_ref(), entry.stream.as_ref())
                    && l.breaking.is_some()
                    && l.state.contains(LeaseState::W)
            })
            .then(|| self.wait())
    }

    /// Wakes operations waiting on the file.
    fn bump(&self) {
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// A wait for the next change on the file.
    fn wait(&self) -> BreakWait {
        BreakWait::new(self.changed.subscribe())
    }

    /// MS-FSA 2.1.4.10: whether the range of `stream` conflicts with a
    /// lock. `exclusive` is the intent of the access (a write, or an
    /// exclusive lock) and `lock_intent` tells a lock request from a read or
    /// write.
    fn range_conflicts(
        &self,
        owner: u64,
        stream: Option<&StreamName>,
        offset: u64,
        length: u64,
        exclusive: bool,
        lock_intent: bool,
    ) -> bool {
        if offset == 0 && length == 0 {
            return false;
        }
        self.locks.iter().any(|l| {
            same_stream(l.stream.as_ref(), stream)
                && overlaps(l.offset, l.length, offset, length)
                && if l.exclusive {
                    l.owner != owner || (exclusive && lock_intent)
                } else {
                    exclusive
                }
        })
    }
}

/// Offset of the last byte of a range. A zero-length range ends just before
/// its offset.
fn last_byte(offset: u64, length: u64) -> u64 {
    if length == 0 {
        offset.wrapping_sub(1)
    } else {
        offset.saturating_add(length - 1)
    }
}

fn overlaps(a_offset: u64, a_length: u64, b_offset: u64, b_length: u64) -> bool {
    if (a_offset == 0 && a_length == 0) || (b_offset == 0 && b_length == 0) {
        return false;
    }
    a_offset <= last_byte(b_offset, b_length) && last_byte(a_offset, a_length) >= b_offset
}

impl Files {
    fn symlink_deleted(&self, link: &LinkPath) -> bool {
        link.symlink_key(self.case_sensitive)
            .is_some_and(|key| self.pending_symlinks.contains_key(&key))
    }

    fn mark_symlink(
        &mut self,
        key: SymlinkKey,
        link: LinkPath,
        is_directory: bool,
        exempt: Option<LeaseId>,
        notices: &mut Vec<Notices>,
    ) {
        let pending = self.pending_symlinks.entry(key).or_insert(PendingLink {
            link,
            is_directory,
            closing: None,
        });
        let link = &pending.link;
        for node in self.nodes.values() {
            let mut state = node.state();
            if state.leases.is_empty() || !state.link_open(link) {
                continue;
            }
            let mut breaks = state
                .break_for(Trigger::Handle, exempt, On::Symlink(link))
                .0;
            breaks.close(state.doom_kept_on_streams(true, Some(link)));
            notices.push(breaks);
        }
    }

    fn release_symlink(&mut self, key: SymlinkKey, owner: u64) -> Option<(SymlinkKey, u64)> {
        let count = self
            .symlink_opens
            .get_mut(&key)
            .expect("registered symlink open");
        *count -= 1;
        if *count != 0 {
            return None;
        }
        self.symlink_opens.remove(&key);
        self.pending_symlinks.get_mut(&key)?.closing = Some(owner);
        Some((key, owner))
    }

    fn closing_symlink(&self, key: &SymlinkKey, owner: u64) -> Option<(&SymlinkKey, &PendingLink)> {
        self.pending_symlinks
            .get_key_value(key)
            .filter(|(_, mark)| mark.closing == Some(owner))
            // A parent or leaf can change while the last close waits for a rename.
            .or_else(|| {
                self.pending_symlinks
                    .iter()
                    .find(|(_, mark)| mark.closing == Some(owner))
            })
    }

    fn reindex_symlinks(&mut self, counts: HashMap<SymlinkKey, usize>) {
        self.symlink_opens = counts;
        for mut mark in std::mem::take(&mut self.pending_symlinks).into_values() {
            if let Some(key) = mark.link.symlink_key(self.case_sensitive) {
                if self.symlink_opens.contains_key(&key) {
                    mark.closing = None;
                }
                self.pending_symlinks.entry(key).or_insert(mark);
            }
        }
    }

    fn unconfirmed_at(&self, link: &LinkPath) -> Option<&Weak<tokio::sync::RwLock<super::Open>>> {
        self.unconfirmed.iter().find_map(|(old, open)| {
            let state = self.nodes.get(old)?.state();
            let matches = state.link_open(link)
                || state.link_deleted(link)
                || state.deleted_streams.iter().any(|stream| {
                    stream
                        .closing_path
                        .as_ref()
                        .is_some_and(|base| base.same_entry(link, state.case_sensitive))
                });
            matches.then_some(open)
        })
    }

    // Opens, leases and pending removals read the ID from the same node.
    fn rekey(&mut self, node: &Arc<FileNode>, index: u64, watches: &super::WatchTable) {
        let mut state = node.state();
        let old = state.key.file_index();
        if old == index {
            self.unconfirmed.remove(&state.key);
            return;
        }
        let new = FileKey::Index(index);
        if self.nodes.contains_key(&new) {
            self.unconfirmed.entry(state.key.clone()).or_default();
            return;
        }
        let directory = state.is_directory;
        self.unconfirmed.remove(&state.key);
        self.nodes.remove(&state.key);
        state.key = new.clone();
        self.nodes.insert(new, Arc::clone(node));
        drop(state);
        if directory {
            watches.rekey(old, index);
            let update = |link: &mut LinkPath| {
                for id in link
                    .ancestors
                    .iter_mut()
                    .chain(link.visible_ancestors.iter_mut().flatten())
                {
                    if *id == old {
                        *id = index;
                    }
                }
            };
            let mut counts = HashMap::new();
            for mark in self.pending_symlinks.values_mut() {
                update(&mut mark.link);
            }
            for node in self.nodes.values() {
                let mut state = node.state();
                let FileState {
                    opens,
                    pending_links,
                    deleted_streams,
                    ..
                } = &mut *state;
                let links = opens
                    .iter_mut()
                    .map(|e| &mut e.link)
                    .chain(pending_links.iter_mut().map(|mark| &mut mark.link))
                    .chain(
                        deleted_streams
                            .iter_mut()
                            .filter_map(|s| s.closing_path.as_mut()),
                    );
                for link in links {
                    update(link);
                }
                for entry in opens {
                    if let Some(key) = entry.link.symlink_key(self.case_sensitive) {
                        *counts.entry(key).or_default() += 1;
                    }
                }
            }
            self.reindex_symlinks(counts);
        }
    }
}

#[cfg(test)]
impl Files {
    fn is_empty(&self) -> bool {
        self.nodes.is_empty()
            && self.symlink_opens.is_empty()
            && self.pending_symlinks.is_empty()
            && self.unconfirmed.is_empty()
            && self.creating.is_empty()
            && self.last_registration.is_empty()
    }
}

impl FileTable {
    pub(crate) fn new(case_sensitive: bool) -> Self {
        Self {
            files: Mutex::new(Files {
                case_sensitive,
                ..Files::default()
            }),
            ..Self::default()
        }
    }

    fn files(&self) -> MutexGuard<'_, Files> {
        lock(&self.files)
    }

    /// Serializes renames on the share: a rename holds this while it checks
    /// the target, renames in the backend, moves the open names and the
    /// change notification watches, and reports the rename.
    pub(crate) async fn rename_lock(&self) -> tokio::sync::RwLockWriteGuard<'_, ()> {
        self.renames.write().await
    }

    /// Keeps renames out while a CREATE runs from its first backend call
    /// until its open is in the table, while a delete calls the backend and
    /// reports the removal, and while a CHANGE_NOTIFY arms a watch. Each
    /// then uses, and reports, the path the entry has on the share.
    pub(crate) async fn names_lock(&self) -> tokio::sync::RwLockReadGuard<'_, ()> {
        self.renames.read().await
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.files().is_empty()
    }

    /// True if an open on the share currently has `path` as its name.
    #[cfg(test)]
    pub(crate) fn path_is_open(&self, path: &SmbPath, case_sensitive: bool) -> bool {
        self.files()
            .nodes
            .values()
            .any(|node| node.state().open_at(path, case_sensitive))
    }

    /// For each of `paths`, whether an open on the share that may write
    /// the file's data, attributes or extended attributes currently has it
    /// as its name. The opens are looked at once for all of them.
    pub(crate) fn open_to_change(
        &self,
        paths: &[SmbPath],
        parent: u64,
        case_sensitive: bool,
    ) -> Vec<bool> {
        if paths.is_empty() {
            return Vec::new();
        }
        let mut open = HashSet::new();
        for node in self.files().nodes.values() {
            for entry in &node.state().opens {
                if entry.sharing.access & (WRITE_ACCESS | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA)
                    == 0
                {
                    continue;
                }
                let id = entry.link.parent_index().unwrap_or(0);
                if parent == 0 || id == 0 || id == parent {
                    open.insert(path_key(&entry.link.path, case_sensitive));
                }
            }
        }
        paths
            .iter()
            .map(|path| open.contains(&path_key(path, case_sensitive)))
            .collect()
    }

    pub(crate) fn delete_pending_at(&self, link: &LinkPath) -> bool {
        let files = self.files();
        files.symlink_deleted(link)
            || files
                .nodes
                .values()
                .any(|node| node.state().link_deleted(link))
    }

    // An unlink can finish while the backend resolves an alias of its name.
    pub(crate) fn closing_targets(&self, source: &FileRef) -> Vec<ClosingTarget> {
        let mut closing = Vec::new();
        let files = self.files();
        let source_link = source
            .node
            .state()
            .entry(source.id)
            .and_then(|e| e.link.symlink_id());
        for (key, mark) in &files.pending_symlinks {
            if mark.closing.is_some() && source_link != Some(key.index) {
                closing.push(ClosingTarget {
                    link: mark.link.clone(),
                    index: key.index,
                    is_directory: mark.is_directory,
                    pending: true,
                });
            }
        }
        for node in files.nodes.values() {
            let state = node.state();
            let mut record = |link: &LinkPath, pending| {
                let index = state.key.file_index();
                if (source_link.is_some() && source_link == link.symlink_id())
                    || (source.is_on(node)
                        && state.same_rename_entry(
                            source,
                            link,
                            link.symlink_index.unwrap_or(index),
                        ))
                {
                    return;
                }
                closing.push(ClosingTarget {
                    link: link.clone(),
                    index,
                    is_directory: state.is_directory,
                    pending,
                });
            };
            for mark in &state.pending_links {
                if mark.closing.is_some() {
                    record(&mark.link, true);
                }
            }
            for stream in &state.deleted_streams {
                if let Some(base) = &stream.closing_path {
                    record(base, false);
                }
            }
        }
        closing
    }

    /// Check opens and pending removals together. CLOSE can move a link
    /// from one to the other without taking the rename lock.
    pub(crate) fn rename_target(
        &self,
        path: &LinkPath,
        index: u64,
        source: &FileRef,
    ) -> RenameTarget {
        let mut target = RenameTarget::default();
        let files = self.files();
        if source.node.state().same_rename_entry(source, path, index) {
            return target;
        }
        if let Some(mark) = path
            .symlink_key(files.case_sensitive)
            .and_then(|key| files.pending_symlinks.get(&key))
        {
            target.pending = true;
            target.is_directory = mark.is_directory;
        }
        for node in files.nodes.values() {
            let state = node.state();
            let same_file = state.key == FileKey::Index(index);
            let pending = state.link_deleted(path);
            // A stream removal still needs its base name, but only a
            // pending link makes that name delete-pending.
            let closing_stream = state.deleted_streams.iter().any(|stream| {
                stream
                    .closing_path
                    .as_ref()
                    .is_some_and(|base| same_file || base.same_entry(path, state.case_sensitive))
            });
            let open = closing_stream || state.open_target(path, index, source);
            target.open |= open;
            target.pending |= pending;
            target.is_directory |= state.is_directory && (open || pending);
        }
        target
    }

    pub(crate) fn begin_create(&self, link: &LinkPath) -> CreateClaim<'_> {
        let mut files = self.files();
        let id = self.next_open.fetch_add(1, Ordering::Relaxed);
        files.creating.insert(
            id,
            Creation {
                link: link.clone(),
                claimed: false,
                removing: None,
            },
        );
        CreateClaim { table: self, id }
    }

    // Only the original handle can distinguish a changed ID from a replacement.
    pub(crate) async fn confirm_rename(&self, link: &LinkPath) -> Result<(), u32> {
        let open = self.files().unconfirmed_at(link).cloned();
        let Some(open) = open else {
            return Ok(());
        };
        let busy = ntstatus::STATUS_SHARING_VIOLATION;
        let open = open.upgrade().ok_or(busy)?;
        let open = open.try_read().map_err(|_| busy)?;
        let file = open.file.as_ref().ok_or(busy)?;
        let info = open
            .handle
            .as_ref()
            .ok_or(busy)?
            .stat()
            .await
            .map_err(|_| busy)?;
        if info.file_index == 0 {
            return Err(busy);
        }
        file.refresh_identity(info.file_index);
        if file.identity_unconfirmed() {
            return Err(busy);
        }
        Ok(())
    }

    /// Whether a new open of the named stream `stream` of the file `info`
    /// describes, reached through `path`, is refused because the file or
    /// the stream is marked for deletion.
    pub(crate) fn stream_delete_pending(
        share: &ShareBindings,
        info: &FileInfo,
        path: &LinkPath,
        stream: &StreamName,
    ) -> bool {
        let key = FileKey::new(
            info.file_index,
            &path.path,
            share.backend.capabilities().case_sensitive,
        );
        let files = share.files.files();
        if files.symlink_deleted(path) {
            return true;
        }
        let Some(node) = files.nodes.get(&key) else {
            return false;
        };
        let state = node.state();
        state.link_deleted(path) || state.stream_deleted(stream)
    }

    /// Breaks handle caching on distinct files open at the target when
    /// `start`. Returns a wait while a break is in progress.
    pub(crate) fn break_handles_at(
        &self,
        path: &LinkPath,
        index: u64,
        source: &FileRef,
        start: bool,
    ) -> Option<BreakWait> {
        let exempt = source.lease_id();
        let mut all = Vec::new();
        let mut wait = None;
        let files = self.files();
        if source.node.state().same_rename_entry(source, path, index) {
            return None;
        }
        for node in files.nodes.values() {
            let mut state = node.state();
            if !state.open_target(path, index, source) {
                continue;
            }
            let waits = if start {
                let (notices, waits) = state.break_for(Trigger::Handle, exempt, On::File);
                all.push(notices);
                waits
            } else {
                state.handle_break_pending(exempt, On::File)
            };
            if waits && wait.is_none() {
                wait = Some(state.wait());
            }
        }
        drop(files);
        drop(all);
        wait
    }

    /// True if an open on the share has a name below the directory `dir`
    /// (MS-FSA 2.1.4.2).
    pub(crate) fn open_below(&self, dir: &SmbPath, index: u64, case_sensitive: bool) -> bool {
        self.files().nodes.values().any(|node| {
            node.state()
                .opens
                .iter()
                .any(|e| e.link.below(dir, index, case_sensitive))
        })
    }

    /// Breaks the handle caching of every lease on a file open below the
    /// directory `dir`, which is being renamed, when `start` (MS-FSA 2.1.4.2,
    /// MS-SMB2 3.3.1.4). Returns a wait for a break to complete while one is
    /// in progress.
    pub(crate) fn break_handles_below(
        &self,
        dir: &SmbPath,
        index: u64,
        case_sensitive: bool,
        start: bool,
    ) -> Option<BreakWait> {
        let mut all = Vec::new();
        let mut wait = None;
        let files = self.files();
        for node in files.nodes.values() {
            let mut state = node.state();
            if !state
                .opens
                .iter()
                .any(|e| e.link.below(dir, index, case_sensitive))
            {
                continue;
            }
            let waits = if start {
                let (notices, waits) = state.break_for(Trigger::Handle, None, On::File);
                all.push(notices);
                waits
            } else {
                state.handle_break_pending(None, On::File)
            };
            if waits && wait.is_none() {
                wait = Some(state.wait());
            }
        }
        drop(files);
        drop(all);
        wait
    }

    /// Stops every acknowledgment timer on the share, as if they were lost.
    #[cfg(test)]
    pub(crate) fn stop_timers(&self) {
        for node in self.files().nodes.values() {
            for lease in &mut node.state().leases {
                if let Some(timer) = lease.breaking.as_mut().and_then(|b| b.timer.take()) {
                    timer.abort();
                }
            }
        }
    }

    /// Moves every open whose name is `from`, or lies below it, to the
    /// matching name under `to`.
    pub(crate) fn rename_paths(
        &self,
        from: &LinkPath,
        to: &LinkPath,
        source: FileKey,
        directory: bool,
        case_sensitive: bool,
    ) -> Vec<(SmbPath, SmbPath)> {
        let mut moved = Vec::new();
        let mut seen = HashSet::new();
        if directory {
            moved.push((from.path.clone(), to.path.clone()));
            seen.insert(path_key(&from.path, case_sensitive));
        }
        let change = PathChange {
            from,
            to,
            dir_index: if directory && from.symlink_index.is_none() {
                source.file_index()
            } else {
                0
            },
            directory,
            case_sensitive,
        };
        let mut files = self.files();
        let mut rekeyed = Vec::new();
        let reindex = directory || from.symlink_id().is_some() || to.symlink_id().is_some();
        // A rename can keep a regular file at the destination and unlink the symlink.
        let moved_mark = to.symlink_id().is_none()
            && from
                .symlink_key(files.case_sensitive)
                .is_some_and(|key| files.pending_symlinks.remove(&key).is_some());
        for mark in files.pending_symlinks.values_mut() {
            change.apply(&mut mark.link, false);
        }
        let mut counts = HashMap::new();
        for node in files.nodes.values() {
            let mut state = node.state();
            let same_file = state.key == source
                || (directory && matches!(state.key, FileKey::Path(_) | FileKey::Live(_)));
            let watch = directory && state.is_directory;
            let mut moved_open = false;
            for entry in &mut state.opens {
                let old = watch.then(|| entry.link.path.clone());
                let moved_entry = change.apply(&mut entry.link, same_file);
                moved_open |= moved_entry;
                if reindex && let Some(key) = entry.link.symlink_key(files.case_sensitive) {
                    *counts.entry(key).or_default() += 1;
                }
                if moved_entry
                    && let Some(old) = old
                    && seen.insert(path_key(&old, case_sensitive))
                {
                    moved.push((old, entry.link.path.clone()));
                }
            }
            state.rename_links(&change, same_file);
            if moved_open && moved_mark {
                state.mark_link(to.clone());
            }
            for stream in &mut state.deleted_streams {
                if let Some(base) = &mut stream.closing_path {
                    change.apply(base, same_file);
                }
            }
            if let Some(path) = change.rebase(&state.name, same_file) {
                state.name = path;
            }
            if matches!(state.key, FileKey::Path(_)) {
                let key = FileKey::Path(path_key(&state.name, case_sensitive));
                if key != state.key {
                    rekeyed.push((state.key.clone(), key));
                }
            }
        }
        if reindex {
            files.reindex_symlinks(counts);
        }
        for (old, new) in rekeyed {
            if files.nodes.contains_key(&new) {
                continue;
            }
            if let Some(node) = files.nodes.remove(&old) {
                node.state().key = new.clone();
                files.nodes.insert(new, node);
            }
        }
        moved
    }
}

pub(crate) enum LockWait {
    Range(tokio::sync::watch::Receiver<u64>),
    Lease(BreakWait),
}

/// One open's entry in its share's [`FileTable`]. Dropping it removes the
/// entry and its locks; [`FileRef::release`] does the same and hands back a
/// delete still to be done.
pub(crate) struct FileRef {
    share: Arc<ShareBindings>,
    node: Arc<FileNode>,
    id: u64,
    granted_access: u32,
    /// The binding of this open's lease, released after the entry leaves
    /// the table.
    lease: Option<LeaseRef>,
    released: bool,
}

impl FileRef {
    #[cfg(test)]
    pub(crate) fn register(
        share: &Arc<ShareBindings>,
        info: &FileInfo,
        path: impl Into<LinkPath>,
        req: OpenRequest,
    ) -> Result<(Self, Option<BreakWait>), Refused> {
        Self::register_with_claim(share, info, path.into(), req, None, None)
    }

    /// Adds the open `req` describes of the file `info` describes, reached
    /// through `path`, holding the lease it asks for. Fails with
    /// STATUS_DELETE_PENDING or STATUS_SHARING_VIOLATION when the opens
    /// already on the file do not allow it. Overwrites and opens beyond
    /// attribute access break conflicting leases and wait for other
    /// clients to write back cached data.
    pub(crate) fn register_with_claim(
        share: &Arc<ShareBindings>,
        info: &FileInfo,
        link: LinkPath,
        req: OpenRequest,
        claim: Option<&CreateClaim<'_>>,
        identity: Option<OpenIdentity>,
    ) -> Result<(Self, Option<BreakWait>), Refused> {
        let path = &link.path;
        let case_sensitive = share.backend.capabilities().case_sensitive;
        let key = FileKey::opened(info, path, case_sensitive, identity.as_ref());
        let table = &share.files;
        let mut files = table.files();
        if files.symlink_deleted(&link) {
            return Err(ntstatus::STATUS_DELETE_PENDING.into());
        }
        // A new base file can reuse the name of a file removed on the host.
        if (claim.is_none() || req.stream.is_some()) && files.unconfirmed_at(&link).is_some() {
            return Err(ntstatus::STATUS_SHARING_VIOLATION.into());
        }
        if files.creating.values().any(|create| {
            create.removing.as_ref().is_some_and(|removing| {
                removing == &key || create.link.matches(&link, case_sensitive)
            })
        }) {
            return Err(ntstatus::STATUS_DELETE_PENDING.into());
        }
        let node = files
            .nodes
            .entry(key.clone())
            .or_insert_with(|| {
                Arc::new_cyclic(|me| FileNode {
                    identity,
                    state: Mutex::new(FileState {
                        me: me.clone(),
                        key,
                        name: path.clone(),
                        is_directory: info.is_directory,
                        opens: Vec::new(),
                        rollback: None,
                        case_sensitive,
                        pending_links: Vec::new(),
                        deleted_streams: Vec::new(),
                        locks: Vec::new(),
                        leases: Vec::new(),
                        changed: tokio::sync::watch::Sender::new(0),
                        ea_changes: 0,
                    }),
                    eas: tokio::sync::Mutex::new(()),
                    overwrite: tokio::sync::Mutex::new(()),
                    times: tokio::sync::RwLock::new(()),
                })
            })
            .clone();
        let mut state = node.state();
        let admission = req.admission();
        if let Err(status) = state.admit(&link, admission, req.stream.as_ref()) {
            let mut wait = None;
            let mut notices = Notices::default();
            // MS-FSA 2.1.5.1.2: a violation breaks the handle caching of
            // the stream being opened.
            let on = On::Stream(req.stream.as_ref());
            if status == ntstatus::STATUS_SHARING_VIOLATION {
                if req.break_handles {
                    let (sent, waits) = state.break_for(Trigger::SharingViolation, req.lease, on);
                    notices = sent;
                    wait = waits.then(|| state.wait());
                } else if state.handle_break_pending(req.lease, on) {
                    wait = Some(state.wait());
                }
            }
            drop(state);
            drop(files);
            drop(notices);
            return Err(Refused { status, wait });
        }
        // Transfer the claim before recording this open. Every later registration
        // revokes it, even if that open closes before the creator resumes.
        let id = table.next_open.fetch_add(1, Ordering::Relaxed);
        state.rollback = claim
            .filter(|claim| claim.exclusive(&files, info.file_index))
            .map(|_| Rollback {
                owner: id,
                removing: false,
            });
        // A client can write, flush and close before the creator even gets its handle.
        for create in files.creating.values_mut() {
            if create.link.matches(&link, case_sensitive) {
                create.claimed = true;
            }
        }
        if info.file_index != 0 && !files.creating.is_empty() {
            // Bound the history even if a backend open stalls indefinitely.
            if files.last_registration.len() >= super::DEFAULT_MAX_OPENS_PER_CONNECTION {
                for create in files.creating.values_mut() {
                    create.claimed = true;
                }
                files.last_registration.clear();
            }
            files.last_registration.insert(info.file_index, id);
        }
        if let Some(key) = link.symlink_key(files.case_sensitive) {
            *files.symlink_opens.entry(key).or_default() += 1;
        }
        state.opens.push(OpenEntry {
            id,
            sharing: admission,
            link,
            stream: req.stream.clone(),
            lease: req.lease,
            owner: req.owner,
            waiting: false,
            durable: None,
        });
        let (notices, wait) = if !req.overwrite && stat_only(req.sharing.access) {
            (Notices::default(), None)
        } else {
            let trigger = Trigger::Open {
                overwrite: req.overwrite,
            };
            let on = On::Stream(req.stream.as_ref());
            let (notices, waits) = state.break_for(trigger, req.lease, on);
            if waits && let Some(entry) = state.opens.last_mut() {
                entry.waiting = true;
            }
            (notices, waits.then(|| state.wait()))
        };
        drop(state);
        drop(files);
        drop(notices);
        let file = Self {
            share: Arc::clone(share),
            node,
            id,
            granted_access: req.sharing.access,
            lease: None,
            released: false,
        };
        Ok((file, wait))
    }

    pub(crate) fn granted_access(&self) -> u32 {
        self.granted_access
    }

    pub(crate) fn downgrade_access(&mut self, access: u32) {
        self.granted_access &= access;
        if let Some(entry) = self.node.state().opens.iter_mut().find(|e| e.id == self.id) {
            entry.sharing.access = self.granted_access;
        }
    }

    /// A reader can cache the old contents while the backend truncates.
    pub(crate) fn finish_overwrite(&self) {
        let notices = {
            let mut state = self.node.state();
            if let Some(entry) = state.opens.iter_mut().find(|e| e.id == self.id) {
                entry.sharing.access = self.granted_access;
            }
            state.break_others(self.id, Trigger::Open { overwrite: true })
        };
        drop(notices);
    }

    pub(crate) fn has_name(&self, path: &SmbPath, stream: Option<&StreamName>) -> bool {
        let state = self.node.state();
        state.entry(self.id).is_some_and(|entry| {
            same_path(&entry.link.path, path, state.case_sensitive)
                && same_stream(entry.stream.as_ref(), stream)
        })
    }

    pub(crate) fn write_break_wait(&self) -> Option<BreakWait> {
        let state = self.node.state();
        state.write_break_wait(state.entry(self.id)?)
    }

    /// Ends the wait of a CREATE that waited for other clients to give up
    /// write caching: `Ok(None)` once it may go ahead, after it passes the
    /// delete-pending and sharing checks the opens on the file now ask
    /// for; a wait while a write break is still in progress; or the
    /// status the CREATE fails with.
    pub(crate) fn end_wait(&self) -> Result<Option<BreakWait>, u32> {
        let files = self.share.files.files();
        let mut state = self.node.state();
        let Some(entry) = state.entry(self.id) else {
            return Err(ntstatus::STATUS_FILE_CLOSED);
        };
        if !entry.waiting {
            return Ok(None);
        }
        if let Some(wait) = state.write_break_wait(entry) {
            return Ok(Some(wait));
        }
        if files.symlink_deleted(&entry.link) {
            return Err(ntstatus::STATUS_DELETE_PENDING);
        }
        state.admit(&entry.link, entry.sharing, entry.stream.as_ref())?;
        if let Some(entry) = state.opens.iter_mut().find(|e| e.id == self.id) {
            entry.waiting = false;
        }
        Ok(None)
    }

    /// Whether this open's file is `node`.
    pub(super) fn is_on(&self, node: &Arc<FileNode>) -> bool {
        Arc::ptr_eq(&self.node, node)
    }

    pub(super) fn node(&self) -> &Arc<FileNode> {
        &self.node
    }

    /// Registration order across all opens of this share.
    pub(super) fn open_id(&self) -> u64 {
        self.id
    }

    pub(super) fn share(&self) -> &Arc<ShareBindings> {
        &self.share
    }

    /// Makes this open a holder of the lease `req` asks for and grants it
    /// the best state within `grantable` that the file allows (MS-SMB2
    /// 3.3.5.9.8, 3.3.5.9.11). Lease breaks held back until the CREATE
    /// response is queued wait for the returned guard.
    pub(super) fn grant_lease(
        &self,
        req: &LeaseRequest,
        grantable: LeaseState,
    ) -> (Granted, GrantGuard) {
        let files = self.share.files.files();
        let mut state = self.node.state();
        let mut sender = Weak::new();
        let mut stream = None;
        if let Some(entry) = state.opens.iter_mut().find(|e| e.id == self.id) {
            entry.lease = Some(req.id);
            sender = entry.owner.clone();
            stream = entry.stream.clone();
        }
        // The lease caches the stream this open is on: opens, locks and
        // leases of the file's other streams take no part.
        let here = |s: &Option<StreamName>| same_stream(s.as_ref(), stream.as_ref());
        let opens: Vec<OpenView> = state
            .opens
            .iter()
            .filter(|e| here(&e.stream))
            .map(|e| OpenView {
                lease: e.lease,
                stat_only: stat_only(e.sharing.access),
            })
            .collect();
        let leases: Vec<(LeaseId, LeaseState)> = state
            .leases
            .iter()
            .filter(|l| here(&l.stream))
            .map(|l| (l.id, l.state))
            .collect();
        let deleted = match &stream {
            Some(stream) => state.stream_deleted(stream),
            None => false,
        };
        let file = FileView {
            opens: &opens,
            leases: &leases,
            has_locks: state.locks.iter().any(|l| here(&l.stream)),
            delete_pending: state
                .entry(self.id)
                .is_some_and(|e| files.symlink_deleted(&e.link) || state.link_deleted(&e.link))
                || deleted,
        };
        let existing = state.leases.iter().position(|l| l.id == req.id);
        let current = existing.map(|at| Current {
            state: state.leases[at].state,
            breaking: state.leases[at].breaking.is_some(),
        });
        let (granted, breaking) = grant(req.id, req.state, current, &file, grantable);
        let lease = match existing {
            Some(at) => {
                let lease = &mut state.leases[at];
                lease.set_state(granted);
                lease
            }
            None => {
                let serial = NEXT_LEASE_SERIAL.fetch_add(1, Ordering::Relaxed);
                state
                    .leases
                    .push(FileLease::new(req, stream, granted, serial));
                state.leases.last_mut().expect("just pushed")
            }
        };
        lease.grants_in_flight += 1;
        debug!(key = ?req.id.key, state = ?lease.state, "lease granted");
        let serial = lease.serial;
        let snapshot = Granted {
            id: lease.id,
            state: lease.state,
            breaking,
            epoch: lease.epoch,
            version: lease.version,
            parent: lease.parent,
        };
        drop(state);
        let guard = GrantGuard::new(Arc::clone(&self.node), req.id, serial, sender);
        (snapshot, guard)
    }

    /// Keeps the lease binding for as long as this open lasts.
    pub(super) fn keep_lease(&mut self, lease: LeaseRef) {
        self.lease = Some(lease);
    }

    /// Marks the open durable, registered as `id` in `table`.
    pub(crate) fn mark_durable(&self, table: &Arc<DurableTable>, id: u64) {
        let mut state = self.node.state();
        if let Some(entry) = state.opens.iter_mut().find(|e| e.id == self.id) {
            entry.durable = Some(DurableMark {
                table: Arc::downgrade(table),
                id,
                detached: false,
                doomed: false,
            });
        }
    }

    /// Takes a durable open off its connection to keep it for reconnect
    /// (MS-SMB2 3.3.7.1): only while its lease caches handles with no break
    /// in progress (Open.OplockState Held), and while its byte-range locks,
    /// if it holds any, are covered by write caching. From then on breaks of
    /// the lease close it instead of going to a client. Returns whether the
    /// open is kept.
    pub(crate) fn try_detach(&self) -> bool {
        let mut state = self.node.state();
        let Some(at) = state.opens.iter().position(|e| e.id == self.id) else {
            return false;
        };
        let entry = &state.opens[at];
        let Some(lease) = entry
            .lease
            .and_then(|id| state.leases.iter().find(|l| l.id == id))
        else {
            return false;
        };
        let has_locks = state.locks.iter().any(|l| l.owner == self.id);
        let keeps = entry
            .durable
            .as_ref()
            .is_some_and(|d| !d.detached && !d.doomed)
            && lease.state.contains(LeaseState::H)
            && lease.breaking.is_none()
            && (!has_locks || lease.state.contains(LeaseState::W));
        if !keeps {
            return false;
        }
        let entry = &mut state.opens[at];
        entry.owner = Weak::new();
        if let Some(mark) = entry.durable.as_mut() {
            mark.detached = true;
        }
        true
    }

    /// Whether a lease break decided to close this open while it was kept
    /// for reconnect.
    pub(crate) fn is_doomed(&self) -> bool {
        self.node
            .state()
            .entry(self.id)
            .and_then(|e| e.durable.as_ref())
            .is_some_and(|d| d.doomed)
    }

    /// Puts an open kept for reconnect back on the connection `owner`
    /// (MS-SMB2 3.3.5.9.7): only while it is still kept, no break decided to
    /// close it, and its lease caches handles. Returns the lease as the
    /// CREATE response reports it, and a guard that holds back break
    /// notifications for the lease until that response is queued.
    pub(crate) fn reattach(&self, owner: Weak<Outbound>) -> Option<(Granted, GrantGuard)> {
        let mut state = self.node.state();
        let at = state.opens.iter().position(|e| e.id == self.id)?;
        let entry = &state.opens[at];
        let id = entry.lease?;
        if !entry
            .durable
            .as_ref()
            .is_some_and(|d| d.detached && !d.doomed)
        {
            return None;
        }
        let lease = state.leases.iter_mut().find(|l| l.id == id)?;
        if !lease.state.contains(LeaseState::H) {
            return None;
        }
        lease.grants_in_flight += 1;
        let serial = lease.serial;
        let granted = Granted {
            id,
            state: lease.state,
            breaking: lease.breaking.is_some(),
            epoch: lease.epoch,
            version: lease.version,
            parent: lease.parent,
        };
        let entry = &mut state.opens[at];
        entry.owner = owner.clone();
        if let Some(mark) = entry.durable.as_mut() {
            mark.detached = false;
        }
        drop(state);
        let guard = GrantGuard::new(Arc::clone(&self.node), id, serial, owner);
        Some((granted, guard))
    }

    /// Breaks the leases on the stream of this open that `trigger` through
    /// it conflicts with: every lease of the stream but the one this open
    /// holds, whichever client holds it.
    pub(crate) fn break_leases(&self, trigger: Trigger) {
        let notices = self.node.state().break_others(self.id, trigger);
        drop(notices);
    }

    /// Closes the opens kept for reconnect on the file's named streams, as
    /// a rename of the file does: their names moved, so no reconnect names
    /// them. Connected opens of the streams keep their leases.
    pub(crate) fn close_kept_stream_opens(&self) {
        let mut notices = Notices::default();
        notices.close(self.node.state().doom_kept_on_streams(false, None));
        drop(notices);
    }

    /// The lease this open holds.
    fn lease_id(&self) -> Option<LeaseId> {
        self.node.state().entry(self.id).and_then(|e| e.lease)
    }

    /// The file id the backend reported for the file, `0` if none.
    pub(crate) fn file_index(&self) -> u64 {
        self.node.state().key.file_index()
    }

    pub(crate) fn live_index(&self) -> Option<u64> {
        self.node.identity.as_ref().map(|id| id.index)
    }

    pub(crate) fn key(&self) -> FileKey {
        self.node.state().key.clone()
    }

    pub(crate) fn identity_unconfirmed(&self) -> bool {
        let files = self.share.files.files();
        files.unconfirmed.contains_key(&self.node.state().key)
    }

    pub(crate) fn remember_rename(&self, open: &Arc<tokio::sync::RwLock<super::Open>>) {
        let mut files = self.share.files.files();
        files
            .unconfirmed
            .insert(self.node.state().key.clone(), Arc::downgrade(open));
    }

    pub(crate) fn refresh_identity(&self, index: u64) {
        self.share
            .files
            .files()
            .rekey(&self.node, index, &self.share.watches);
    }

    // A CREATE can confirm the ID while another open arms or ends a watch.
    pub(crate) fn with_file_index<T>(&self, f: impl FnOnce(u64) -> T) -> T {
        let _files = self.share.files.files();
        f(self.file_index())
    }

    pub(crate) fn link(&self) -> LinkPath {
        self.node
            .state()
            .entry(self.id)
            .map(|e| e.link.clone())
            .unwrap_or_default()
    }

    /// The open's current name.
    pub(crate) fn path(&self) -> SmbPath {
        self.node
            .state()
            .entry(self.id)
            .map(|e| e.link.path.clone())
            .unwrap_or_default()
    }

    /// A rename can change both the name and the directory that hears a change.
    pub(crate) fn notify_path(&self) -> (SmbPath, Vec<u64>) {
        self.node
            .state()
            .entry(self.id)
            .map(|e| (e.link.path.clone(), e.link.notify_ancestors().to_vec()))
            .unwrap_or_default()
    }

    /// The names the opens of this file have, each once: every path a
    /// watch of it can be armed under.
    pub(crate) fn open_paths(&self) -> Vec<SmbPath> {
        let state = self.node.state();
        let mut paths: Vec<SmbPath> = Vec::new();
        for entry in &state.opens {
            if !paths.contains(&entry.link.path) {
                paths.push(entry.link.path.clone());
            }
        }
        paths
    }

    /// True if this is an entry for the file `info` describes, reached
    /// through `path`.
    pub(crate) fn is_for(
        &self,
        info: &FileInfo,
        path: &SmbPath,
        identity: Option<OpenIdentity>,
    ) -> bool {
        let case_sensitive = self.share.backend.capabilities().case_sensitive;
        FileKey::opened(info, path, case_sensitive, identity.as_ref()) == self.node.state().key
    }

    pub(crate) fn delete_pending(&self) -> bool {
        let files = self.share.files.files();
        let state = self.node.state();
        state.entry(self.id).is_some_and(|entry| {
            files.symlink_deleted(&entry.link) || state.link_deleted(&entry.link)
        })
    }

    pub(crate) fn is_directory(&self) -> bool {
        self.node.state().is_directory
    }

    /// How many times the file's extended attributes were set while it
    /// has been open.
    pub(crate) fn ea_changes(&self) -> u64 {
        self.node.state().ea_changes
    }

    /// Counts a set of the file's extended attributes.
    pub(crate) fn count_ea_change(&self) {
        self.node.state().ea_changes += 1;
    }

    pub(crate) fn time_lock(&self) -> &tokio::sync::RwLock<()> {
        &self.node.times
    }

    /// Waits for the sets of the file's extended attributes in progress
    /// through other opens, and keeps others out until dropped.
    pub(crate) async fn lock_eas(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.node.eas.lock().await
    }

    /// An open on a named stream reports its stream's disposition.
    /// Other opens report the disposition of their link.
    pub(crate) fn stream_delete_pending(&self) -> bool {
        let files = self.share.files.files();
        let state = self.node.state();
        state
            .entry(self.id)
            .is_some_and(|entry| match &entry.stream {
                Some(stream) => state.stream_deleted(stream),
                None => files.symlink_deleted(&entry.link) || state.link_deleted(&entry.link),
            })
    }

    /// The named stream this open is on, under its current name; `None`
    /// for the default stream or the directory.
    pub(crate) fn stream(&self) -> Option<StreamName> {
        self.node
            .state()
            .entry(self.id)
            .and_then(|e| e.stream.clone())
    }

    /// Whether an open is on the named stream `stream` of the file, or the
    /// stream is marked for deletion.
    pub(crate) fn stream_in_use(&self, stream: &StreamName) -> bool {
        let state = self.node.state();
        state.stream_open(stream) || state.stream_deleted(stream)
    }

    /// Whether an open other than this one is on `stream` of the file, the
    /// default stream when `None`.
    pub(crate) fn others_on(&self, stream: Option<&StreamName>) -> bool {
        self.node
            .state()
            .opens
            .iter()
            .any(|e| e.id != self.id && same_stream(e.stream.as_ref(), stream))
    }

    /// Whether this open and `other` are on the same file of one share,
    /// whatever their streams.
    pub(crate) fn same_file_as(&self, other: &FileRef) -> bool {
        Arc::ptr_eq(&self.node, &other.node)
    }

    /// Whether this open and `other` are on the same data: the same stream
    /// of the same file on one share.
    pub(crate) fn same_data_as(&self, other: &FileRef) -> bool {
        self.same_file_as(other) && same_stream(self.stream().as_ref(), other.stream().as_ref())
    }

    /// Whether this open, moved onto the default stream, passes the
    /// sharing checks against the file's other opens (MS-FSA 2.1.5.1.2.1,
    /// 2.1.5.1.2.2).
    pub(crate) fn admitted_on_default(&self) -> bool {
        let state = self.node.state();
        let Some(sharing) = state.entry(self.id).map(|e| e.sharing) else {
            return false;
        };
        !state
            .opens
            .iter()
            .any(|e| e.id != self.id && !e.waiting && e.conflicts_with(sharing, None))
    }

    /// Moves the opens on the stream `from` of the file, their byte-range
    /// locks and the stream's mark for deletion to `to`, which the backend
    /// just renamed it to; `None` is the default stream (MS-FSA
    /// 2.1.5.15.12.1). A named stream renamed to the default stream leaves
    /// its mark behind: the file is not deleted for it.
    ///
    /// The leases of the moved opens move with them. An open moved off
    /// the default stream is no longer durable, and its lease breaks to
    /// NONE: the file it cached is empty now. A named stream renamed to
    /// another name breaks the handle caching of the leases on it, all but
    /// this open's (MS-FSA 2.1.5.15.12).
    pub(crate) fn rename_stream(&self, from: Option<&StreamName>, to: Option<&StreamName>) {
        let notices = {
            let mut state = self.node.state();
            let state = &mut *state;
            let own = state.entry(self.id).and_then(|e| e.lease);
            let moved = |stream: &Option<StreamName>| same_stream(stream.as_ref(), from);
            let mut leases = Vec::new();
            for entry in state.opens.iter_mut().filter(|e| moved(&e.stream)) {
                entry.stream = to.cloned();
                leases.extend(entry.lease);
                if from.is_none() {
                    entry.durable = None;
                }
            }
            for lock in state.locks.iter_mut().filter(|l| moved(&l.stream)) {
                lock.stream = to.cloned();
            }
            for lease in state.leases.iter_mut().filter(|l| leases.contains(&l.id)) {
                lease.stream = to.cloned();
            }
            if let Some(from) = from {
                let marked = state.stream_deleted(from);
                state.deleted_streams.retain(|s| !s.name.matches(from));
                if let Some(to) = to.filter(|_| marked) {
                    state.mark_stream(to.clone());
                }
            }
            let mut notices = Notices::default();
            if from.is_none() {
                for id in leases {
                    let Some(at) = state.leases.iter().position(|l| l.id == id) else {
                        continue;
                    };
                    match &mut state.leases[at].breaking {
                        Some(breaking) => breaking.required = LeaseState::NONE,
                        None => state.start_break(at, LeaseState::NONE, &mut notices),
                    }
                }
            } else if to.is_some() {
                notices = state.break_for(Trigger::Handle, own, On::Stream(to)).0;
            }
            notices
        };
        drop(notices);
    }

    /// Marks or clears this open's link or named stream. Its last close
    /// removes it.
    ///
    /// Marking the file or the stream breaks the handle caching of the
    /// leases on the stream this open is on, all but this open's, under the
    /// same lock, so no lease caches handles to it once it is marked
    /// (MS-FSA 2.1.4.12, 2.1.5.18). The leases on the file's named streams
    /// keep theirs when the file is marked; opens kept for reconnect under
    /// one no connected open holds are closed, so they do not keep the file.
    pub(crate) fn set_delete_pending(&self, delete: bool) {
        let mut notices = Vec::new();
        {
            let mut files = self.share.files.files();
            let mut state = self.node.state();
            let Some(entry) = state.entry(self.id) else {
                return;
            };
            let (lease, path, stream) = (entry.lease, entry.link.clone(), entry.stream.clone());
            if stream.is_none()
                && let Some(key) = path.symlink_key(files.case_sensitive)
            {
                let directory = state.is_directory;
                drop(state);
                if delete {
                    files.mark_symlink(key, path, directory, lease, &mut notices);
                } else {
                    files.pending_symlinks.remove(&key);
                }
            } else if delete {
                notices.push(state.mark_delete(path, stream, lease));
            } else if let Some(stream) = stream {
                state.deleted_streams.retain(|s| !s.name.matches(&stream));
            } else {
                let case_sensitive = state.case_sensitive;
                state
                    .pending_links
                    .retain(|link| !link.link.same_entry(&path, case_sensitive));
            }
        }
        drop(notices);
    }

    pub(crate) fn overwrite_lock(&self) -> &tokio::sync::Mutex<()> {
        &self.node.overwrite
    }

    /// Open streams stay marked until their last close. The overwrite
    /// owns only the unopened streams it marks itself.
    pub(crate) fn delete_streams(&self, streams: Vec<StreamName>) -> StreamRemovals<'_> {
        let mut removals = StreamRemovals {
            file: self,
            streams: Vec::new(),
        };
        if streams.is_empty() {
            return removals;
        }
        let mut notices = Vec::new();
        let mut state = self.node.state();
        for stream in streams {
            notices.push(
                state
                    .break_for(Trigger::Handle, None, On::Stream(Some(&stream)))
                    .0,
            );
            if state.stream_deleted(&stream) {
                continue;
            }
            if state.stream_open(&stream) {
                state.mark_stream(stream.clone());
                removals.streams.push((stream, true));
            } else {
                state.deleted_streams.push(PendingStream {
                    name: stream.clone(),
                    overwrite: Some(self.id),
                    closing_path: None,
                });
                removals.streams.push((stream, false));
            }
        }
        drop(state);
        drop(notices);
        removals
    }

    /// Takes a byte-range lock for this open (MS-FSA 2.1.5.8). Fails with
    /// STATUS_INVALID_LOCK_RANGE when the range passes the largest offset,
    /// STATUS_INSUFFICIENT_RESOURCES when the open already holds `limit`
    /// locks, and STATUS_LOCK_NOT_GRANTED when it conflicts with a lock
    /// already held.
    pub(crate) fn lock_range(
        &self,
        offset: u64,
        length: u64,
        exclusive: bool,
        limit: usize,
    ) -> Result<(), u32> {
        if self
            .lock_range_or_wait(offset, length, exclusive, limit, || Ok(()))?
            .is_some()
        {
            return Err(ntstatus::STATUS_LOCK_NOT_GRANTED);
        }
        Ok(())
    }

    /// Takes the lock or subscribes to the next change before releasing
    /// the file mutex. A release before the first poll still wakes the caller.
    pub(crate) fn lock_range_or_wait(
        &self,
        offset: u64,
        length: u64,
        exclusive: bool,
        limit: usize,
        claim: impl FnOnce() -> Result<(), u32>,
    ) -> Result<Option<LockWait>, u32> {
        if length != 0 && offset.checked_add(length - 1).is_none() {
            return Err(ntstatus::STATUS_INVALID_LOCK_RANGE);
        }
        let mut state = self.node.state();
        let entry = state
            .entry(self.id)
            .filter(|e| !e.durable.as_ref().is_some_and(|d| d.detached))
            .ok_or(ntstatus::STATUS_FILE_CLOSED)?;
        if state.locks.iter().filter(|l| l.owner == self.id).count() >= limit {
            return Err(ntstatus::STATUS_INSUFFICIENT_RESOURCES);
        }
        let stream = entry.stream.clone();
        // A detached lease holder can own the conflicting range. Breaking
        // its lease closes that open and releases its locks.
        let exempt = entry.lease;
        let (notices, caching_writes) =
            state.break_for(Trigger::Write, exempt, On::Stream(stream.as_ref()));
        let result = if caching_writes {
            Ok(Some(LockWait::Lease(state.wait())))
        } else if state.range_conflicts(self.id, stream.as_ref(), offset, length, exclusive, true) {
            Ok(Some(LockWait::Range(state.changed.subscribe())))
        } else {
            claim().map(|()| {
                state.locks.push(RangeLock {
                    owner: self.id,
                    stream,
                    offset,
                    length,
                    exclusive,
                });
                None
            })
        };
        drop(state);
        drop(notices);
        result
    }

    /// Releases a lock this open holds on exactly this range, an exclusive
    /// one first (MS-FSA 2.1.5.9). Fails with STATUS_RANGE_NOT_LOCKED when it
    /// holds none.
    pub(crate) fn unlock_range(&self, offset: u64, length: u64) -> Result<(), u32> {
        let mut state = self.node.state();
        let matches = |l: &RangeLock, exclusive: bool| {
            l.owner == self.id
                && l.offset == offset
                && l.length == length
                && l.exclusive == exclusive
        };
        let at = state
            .locks
            .iter()
            .position(|l| matches(l, true))
            .or_else(|| state.locks.iter().position(|l| matches(l, false)))
            .ok_or(ntstatus::STATUS_RANGE_NOT_LOCKED)?;
        state.locks.remove(at);
        state.bump();
        Ok(())
    }

    /// Releases the lock [`FileRef::lock_range`] took last with these
    /// arguments.
    pub(crate) fn undo_lock(&self, offset: u64, length: u64, exclusive: bool) {
        let mut state = self.node.state();
        if let Some(at) = state.locks.iter().rposition(|l| {
            l.owner == self.id
                && l.offset == offset
                && l.length == length
                && l.exclusive == exclusive
        }) {
            state.locks.remove(at);
            state.bump();
        }
    }

    /// Fails with STATUS_FILE_LOCK_CONFLICT when a read (or a write, if
    /// `write`) of the range through this open conflicts with a byte-range
    /// lock (MS-FSA 2.1.5.3, 2.1.5.4).
    pub(crate) fn check_io(&self, offset: u64, length: u64, write: bool) -> Result<(), u32> {
        let state = self.node.state();
        let stream = state.entry(self.id).and_then(|e| e.stream.as_ref());
        if state.range_conflicts(self.id, stream, offset, length, write, false) {
            return Err(ntstatus::STATUS_FILE_LOCK_CONFLICT);
        }
        Ok(())
    }

    /// Keep other opens out until rollback releases the created file.
    pub(crate) fn reserve_rollback(&self) -> bool {
        let mut state = self.node.state();
        let Some(rollback) = &mut state.rollback else {
            return false;
        };
        if rollback.owner != self.id {
            return false;
        }
        rollback.removing = true;
        true
    }

    /// A failed stream CREATE also owns its new base until another open claims it.
    pub(crate) fn mark_created_base(&self) {
        let mut state = self.node.state();
        if state.opens.len() == 1
            && let Some(entry) = state.entry(self.id)
        {
            let link = entry.link.clone();
            state.mark_link(link);
        }
    }

    /// Releases the open and its locks. A marked link or stream remains
    /// reserved from its last close until the removal finishes.
    pub(crate) fn release(mut self, delete_on_close: bool) -> Option<PendingDelete> {
        self.detach(delete_on_close)
    }

    fn detach(&mut self, delete_on_close: bool) -> Option<PendingDelete> {
        let mut notices = Vec::new();
        let pending = self.detach_entry(delete_on_close, &mut notices);
        drop(notices);
        pending
    }

    /// Queue lease breaks and durable closes for delivery after both locks are released.
    fn detach_entry(
        &mut self,
        delete_on_close: bool,
        notices: &mut Vec<Notices>,
    ) -> Option<PendingDelete> {
        if std::mem::replace(&mut self.released, true) {
            return None;
        }
        let mut files = self.share.files.files();
        let mut state = self.node.state();
        let entry = state
            .opens
            .iter()
            .position(|e| e.id == self.id)
            .map(|at| state.opens.remove(at));
        state.locks.retain(|l| l.owner != self.id);
        // MS-SMB2 3.3.4.17: a lease ends with its last open, without a
        // notification; a break in progress completes with it.
        if let Some(id) = entry.as_ref().and_then(|e| e.lease)
            && state.holders(id).next().is_none()
        {
            state.leases.retain(|l| l.id != id);
        }
        if entry.is_some() {
            state.bump();
        }
        let entry = entry?;
        let key = entry.link.symlink_key(files.case_sensitive);
        let rollback = state
            .rollback
            .as_ref()
            .is_some_and(|r| r.owner == self.id && r.removing);
        if delete_on_close
            && entry.stream.is_none()
            && !rollback
            && let Some(key) = &key
        {
            let directory = state.is_directory;
            drop(state);
            files.mark_symlink(
                key.clone(),
                entry.link.clone(),
                directory,
                entry.lease,
                notices,
            );
            state = self.node.state();
        } else if delete_on_close {
            notices.push(state.mark_delete(entry.link.clone(), entry.stream.clone(), entry.lease));
        }
        let symlink = key.and_then(|key| files.release_symlink(key, entry.id));
        let case_sensitive = state.case_sensitive;
        let link = if !state.pending_links.is_empty()
            && !state.link_open(&entry.link)
            && let Some(link) = state.pending_links.iter_mut().find(|link| {
                link.closing.is_none() && link.link.same_entry(&entry.link, case_sensitive)
            }) {
            link.closing = Some(entry.id);
            Some(entry.id)
        } else {
            None
        };
        let stream = if let Some(stream) = entry.stream
            && !state.deleted_streams.is_empty()
            && !state.stream_open(&stream)
            && let Some(mark) = state
                .deleted_streams
                .iter_mut()
                .find(|s| s.name.matches(&stream))
        {
            mark.closing_path = Some(entry.link);
            Some(stream)
        } else {
            None
        };
        // An unlink of a new file must exclude opens through every alias.
        if let Some(rollback) = &state.rollback
            && rollback.owner == self.id
            && (!rollback.removing || link.is_none())
        {
            state.rollback = None;
        }
        if link.is_some() || stream.is_some() || symlink.is_some() {
            return Some(PendingDelete {
                share: Arc::clone(&self.share),
                node: Arc::clone(&self.node),
                link,
                symlink,
                stream,
                is_directory: state.is_directory,
            });
        }
        if !state.unused() {
            return None;
        }
        let key = state.key.clone();
        drop(state);
        remove_node(&mut files, &key, &self.node);
        None
    }
}

/// Borrows the open so its node stays registered until the marks are gone.
pub(crate) struct StreamRemovals<'a> {
    file: &'a FileRef,
    // Inventory order, with a flag for a committed removal or last-close mark.
    streams: Vec<(StreamName, bool)>,
}

impl StreamRemovals<'_> {
    pub(crate) async fn run(mut self, filter: u32) -> Result<(), SmbError> {
        let share = &self.file.share;
        let _renames = if self.streams.iter().all(|(_, committed)| *committed) {
            None
        } else {
            Some(share.files.rename_lock().await)
        };
        let (path, ancestors) = self.file.notify_path();
        let file_index = self.file.file_index();
        let mut result = Ok(());
        for (stream, committed) in &mut self.streams {
            if *committed {
                continue;
            }
            if let Err(e) = share.backend.remove_stream(&path, file_index, stream).await {
                result = Err(stream_error(e));
                break;
            }
            *committed = true;
        }
        if !share.watches.is_empty() {
            let mut changes = Vec::new();
            if share.named_streams {
                changes.extend(self.streams.iter().filter(|(_, committed)| *committed).map(
                    |(name, _)| Change {
                        path: &path,
                        ancestors: &ancestors,
                        stream: Some(name),
                        action: FILE_ACTION_REMOVED_STREAM,
                        filter: FILE_NOTIFY_CHANGE_STREAM_NAME,
                        seen: false,
                    },
                ));
            }
            changes.push(Change {
                path: &path,
                ancestors: &ancestors,
                stream: None,
                action: FILE_ACTION_MODIFIED,
                filter,
                seen: true,
            });
            share.watches.report(&changes);
        }
        drop(self);
        result
    }
}

impl Drop for StreamRemovals<'_> {
    fn drop(&mut self) {
        if !self.streams.is_empty() {
            self.file
                .node
                .state()
                .deleted_streams
                .retain(|mark| mark.overwrite != Some(self.file.id));
        }
    }
}

impl Drop for FileRef {
    /// An entry dropped without a release still leaves the table. When it
    /// was the last open of a delete-pending file, the removal runs on the
    /// current runtime; without one, the name is freed and the file stays.
    fn drop(&mut self) {
        let Some(pending) = self.detach(false) else {
            return;
        };
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(pending.run());
        }
    }
}

/// True if `path` lies below the directory `dir`.
fn is_below(path: &SmbPath, dir: &SmbPath, case_sensitive: bool) -> bool {
    path.components().len() > dir.components().len()
        && rebase(path, dir, dir, case_sensitive).is_some()
}

fn remove_node(files: &mut Files, key: &FileKey, node: &Arc<FileNode>) {
    if files.nodes.get(key).is_some_and(|n| Arc::ptr_eq(n, node)) {
        files.unconfirmed.remove(key);
        files.nodes.remove(key);
    }
}

/// A last close can retire both a link and a named stream. Dropping
/// the removal releases only the marks owned by this close.
pub(crate) struct PendingDelete {
    share: Arc<ShareBindings>,
    node: Arc<FileNode>,
    link: Option<u64>,
    symlink: Option<(SymlinkKey, u64)>,
    stream: Option<StreamName>,
    is_directory: bool,
}

impl PendingDelete {
    /// Whether this removes a named stream, not the file.
    pub(crate) fn is_stream(&self) -> bool {
        self.link.is_none() && self.symlink.is_none()
    }

    fn stream_target(&self, stream: &StreamName) -> Option<(SmbPath, u64)> {
        let files = self.share.files.files();
        let state = self.node.state();
        if files.unconfirmed.contains_key(&state.key) || state.stream_open(stream) {
            return None;
        }
        let mark = state
            .deleted_streams
            .iter()
            .find(|s| s.name.matches(stream))?;
        Some((
            mark.closing_path.as_ref()?.path.clone(),
            state.key.file_index(),
        ))
    }

    fn link_target(&self) -> Option<(SmbPath, u64, bool, Vec<u64>)> {
        let Some((key, owner)) = &self.symlink else {
            return self.node_target();
        };
        let files = self.share.files.files();
        let (key, pending) = files.closing_symlink(key, *owner)?;
        let link = &pending.link;
        Some((
            link.path.clone(),
            key.index,
            true,
            link.notify_ancestors().to_vec(),
        ))
    }

    fn node_target(&self) -> Option<(SmbPath, u64, bool, Vec<u64>)> {
        let owner = self.link?;
        let files = self.share.files.files();
        let mut state = self.node.state();
        if files.unconfirmed.contains_key(&state.key) {
            return None;
        }
        let at = state.closing_link(owner)?;
        let link = &state.pending_links[at].link;
        let index = self
            .node
            .identity
            .as_ref()
            .map_or_else(|| state.key.file_index(), |id| id.index);
        if state.rollback.as_ref().is_some_and(|r| r.owner == owner) {
            let path = link.rollback_path(index)?;
            let ancestors = if path == &link.path {
                link.notify_ancestors().to_vec()
            } else {
                Vec::new()
            };
            return Some((path.clone(), index, false, ancestors));
        }
        Some((
            link.path.clone(),
            link.symlink_index.unwrap_or(index),
            link.symlink_index.is_some(),
            link.notify_ancestors().to_vec(),
        ))
    }

    /// Removes the file from the share, reports the removal to the share's
    /// watchers (MS-FSA 2.1.5.5), then frees its name in the table. A
    /// failed delete does not fail the close (MS-SMB2 3.3.4.17); a
    /// directory that gained entries stays (MS-FSA 2.1.5.5). A named
    /// stream is removed from the file its opens are on.
    pub(crate) async fn run(self) {
        if let Some(stream) = &self.stream {
            // No CREATE runs until the mark is cleared, so none can make the
            // stream again in between, and no rename moves the file.
            let share = Arc::clone(&self.share);
            let _renames = share.files.rename_lock().await;
            if let Some((path, file_index)) = self.stream_target(stream)
                && let Err(e) = share.backend.remove_stream(&path, file_index, stream).await
            {
                let e = stream_error(e);
                debug!(error = %e, path = %path, stream = ?stream.as_str(), "stream removal failed");
            }
            if self.is_stream() {
                drop(self);
                return;
            }
        }
        let share = Arc::clone(&self.share);
        let _names = share.files.names_lock().await;
        // A failed CREATE can own the new referent and also be the last
        // open of a symlink marked by an earlier handle.
        if self.symlink.is_some()
            && let Some(target) = self.node_target()
        {
            self.unlink(target).await;
        }
        if let Some(target) = self.link_target() {
            self.unlink(target).await;
        }
        // Free the name before a waiting rename can reuse its path key.
        drop(self);
    }

    async fn unlink(&self, (path, file_index, symlink, ancestors): (SmbPath, u64, bool, Vec<u64>)) {
        let filter = if self.is_directory {
            FILE_NOTIFY_CHANGE_DIR_NAME
        } else {
            FILE_NOTIFY_CHANGE_FILE_NAME
        };
        let removed = [Change {
            path: &path,
            ancestors: &ancestors,
            stream: None,
            action: FILE_ACTION_REMOVED,
            filter,
            seen: true,
        }];
        let expected = self.share.watches.expect(&removed, None);
        match self
            .share
            .backend
            .unlink_open_entry(&path, file_index, symlink)
            .await
        {
            Ok(()) => expected.report(&self.share.watches, &removed),
            Err(SmbError::NotEmpty) => {
                debug!(path = %path, "delete-on-close skipped a non-empty directory");
            }
            Err(e) => warn!(error = %e, path = %path, "delete-on-close failed"),
        }
    }
}

impl Drop for PendingDelete {
    fn drop(&mut self) {
        let mut files = self.share.files.files();
        if let Some((key, owner)) = &self.symlink
            && let Some((key, _)) = files.closing_symlink(key, *owner)
        {
            let key = key.clone();
            files.pending_symlinks.remove(&key);
        }
        let mut state = self.node.state();
        if let Some(stream) = &self.stream
            && !state.stream_open(stream)
        {
            state.deleted_streams.retain(|s| !s.name.matches(stream));
        }
        state.rollback.take_if(|r| self.link == Some(r.owner));
        if let Some(id) = self.link
            && let Some(at) = state.closing_link(id)
        {
            state.pending_links.remove(at);
            if let Some(entry) = state.opens.first() {
                state.name = entry.link.path.clone();
            }
        }
        if !state.unused() {
            return;
        }
        let key = state.key.clone();
        drop(state);
        remove_node(&mut files, &key, &self.node);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::OpenOptions;
    use crate::server::{ShareBindings, ShareMode};
    use crate::tests::memfs::MemFsBackend;

    const RW: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE;
    const ALL: u32 = RW | FILE_SHARE_DELETE;
    const CAP: usize = super::super::DEFAULT_MAX_LOCKS_PER_OPEN;

    fn share() -> Arc<ShareBindings> {
        share_on(MemFsBackend::new())
    }

    fn share_on(backend: impl crate::ShareBackend) -> Arc<ShareBindings> {
        ShareBindings::new(
            "s".to_string(),
            Arc::new(backend),
            ShareMode::Public,
            HashMap::new(),
            false,
            true,
            true,
        )
    }

    fn info(file_index: u64) -> FileInfo {
        let mut info = FileInfo::new("");
        info.file_index = file_index;
        info
    }

    fn p(s: &str) -> SmbPath {
        s.parse().unwrap()
    }

    fn link(name: &str) -> LinkPath {
        LinkPath::from(&p(name))
    }

    fn open(
        share: &Arc<ShareBindings>,
        name: &str,
        access: u32,
        share_access: u32,
    ) -> Result<FileRef, u32> {
        FileRef::register(
            share,
            &info(7),
            &p(name),
            Sharing {
                access,
                share: share_access,
            }
            .into(),
        )
        .map(|(file, _)| file)
        .map_err(|r| r.status)
    }

    #[test]
    fn sharing_modes_are_checked_both_ways() {
        let s = share();
        let a = open(&s, "f", FILE_READ_DATA | FILE_WRITE_DATA, 0).unwrap();
        assert_eq!(
            open(&s, "f", FILE_READ_DATA, ALL).err(),
            Some(ntstatus::STATUS_SHARING_VIOLATION)
        );
        // Attribute-only access never conflicts.
        let attrs = open(&s, "f", 0x80, 0).unwrap();
        assert!(a.release(false).is_none());
        let b = open(&s, "f", FILE_READ_DATA, FILE_SHARE_READ).unwrap();
        assert_eq!(
            open(&s, "f", FILE_WRITE_DATA, ALL).err(),
            Some(ntstatus::STATUS_SHARING_VIOLATION)
        );
        assert_eq!(
            open(&s, "f", FILE_READ_DATA, FILE_SHARE_WRITE).err(),
            Some(ntstatus::STATUS_SHARING_VIOLATION)
        );
        let c = open(&s, "f", FILE_READ_DATA, ALL).unwrap();
        for f in [attrs, b, c] {
            assert!(f.release(false).is_none());
        }
        assert!(s.files.files().is_empty());
    }

    #[cfg(feature = "localfs")]
    #[tokio::test]
    async fn pending_delete_checks_the_original_file_index() {
        let dir = tempfile::tempdir().unwrap();
        let original = p("original.txt");
        let other = p("other.txt");
        std::fs::write(dir.path().join("original.txt"), b"original").unwrap();
        std::fs::write(dir.path().join("other.txt"), b"other").unwrap();

        let share = share_on(crate::LocalFsBackend::new(dir.path()).unwrap());
        let (handle, _) = share
            .backend
            .open(&original, OpenOptions::default())
            .await
            .unwrap();
        let original_info = handle.stat().await.unwrap();
        assert_ne!(original_info.file_index, 0);
        handle.close().await.unwrap();

        let (file, _) = FileRef::register(
            &share,
            &original_info,
            &other,
            Sharing {
                access: DELETE,
                share: ALL,
            }
            .into(),
        )
        .ok()
        .unwrap();
        file.release(true).unwrap().run().await;

        assert_eq!(
            std::fs::read(dir.path().join("other.txt")).unwrap(),
            b"other"
        );
        assert!(share.files.files().is_empty());
    }

    #[test]
    fn identity_not_name_decides_the_file() {
        let s = share();
        let _a = open(&s, "one", FILE_WRITE_DATA, 0).unwrap();
        assert_eq!(
            open(&s, "other-link", FILE_READ_DATA, ALL).err(),
            Some(ntstatus::STATUS_SHARING_VIOLATION)
        );
    }

    #[test]
    fn same_file_ignores_streams_and_same_data_does_not() {
        let s = share();
        let sharing = Sharing {
            access: FILE_READ_DATA,
            share: ALL,
        };
        let stream = OpenRequest {
            sharing,
            stream: Some("s".parse().unwrap()),
            ..OpenRequest::default()
        };
        let file = open(&s, "f", FILE_READ_DATA, ALL).unwrap();
        let (on_stream, _) = FileRef::register(&s, &info(7), &p("f"), stream).unwrap();
        let (other, _) = FileRef::register(&s, &info(8), &p("g"), sharing.into()).unwrap();
        assert!(file.same_file_as(&on_stream));
        assert!(!file.same_data_as(&on_stream));
        assert!(!file.same_file_as(&other));
        assert!(!file.same_data_as(&other));
        for f in [file, on_stream, other] {
            assert!(f.release(false).is_none());
        }
    }

    #[tokio::test]
    async fn cancelling_a_queued_overwrite_preserves_other_stream_removals() {
        let share = share();
        let a = open(&share, "f", FILE_WRITE_DATA, ALL).unwrap();
        let b = open(&share, "f", FILE_WRITE_DATA, ALL).unwrap();
        let first = "first".parse::<StreamName>().unwrap();
        let second = "second".parse::<StreamName>().unwrap();
        let other = a.delete_streams(vec![first.clone()]);
        let names = share.files.names_lock().await;
        {
            let pending = b.delete_streams(vec![first.clone(), second.clone()]);
            assert!(b.node.state().stream_deleted(&second));
            tokio::select! {
                biased;
                _ = pending.run(0) => panic!("removal must wait for the names lock"),
                () = std::future::ready(()) => {}
            }
        }
        assert!(a.node.state().stream_deleted(&first));
        assert!(!a.node.state().stream_deleted(&second));
        drop(names);
        drop(other);
        drop((a, b));
        assert!(share.files.is_empty());
    }

    #[test]
    fn delete_pending_blocks_opens_until_the_last_close() {
        let s = share();
        let a = open(&s, "f", DELETE, ALL).unwrap();
        let b = open(&s, "f", FILE_READ_DATA, ALL).unwrap();
        a.set_delete_pending(true);
        assert!(b.delete_pending());
        assert_eq!(
            open(&s, "f", FILE_READ_DATA, ALL).err(),
            Some(ntstatus::STATUS_DELETE_PENDING)
        );
        assert!(a.release(false).is_none());
        let pending = b.release(false).expect("last close removes the file");
        assert_eq!(pending.link_target(), Some((p("f"), 7, false, vec![])));
        assert_eq!(
            open(&s, "f", FILE_READ_DATA, ALL).err(),
            Some(ntstatus::STATUS_DELETE_PENDING)
        );
        drop(pending);
        assert!(open(&s, "f", FILE_READ_DATA, ALL).is_ok());
    }

    #[test]
    fn pending_symlink_outlives_its_first_node_until_last_close() {
        let s = share();
        let mut path = link("dir\\link");
        path.symlink_index = Some(200);
        let register = |index| {
            FileRef::register(&s, &info(index), path.clone(), OpenRequest::default())
                .unwrap()
                .0
        };
        let mut upper = link("dir\\LINK");
        upper.symlink_index = path.symlink_index;
        for _ in 0..3 {
            let first = register(100);
            let second = register(300);
            assert!(!s.files.rename_target(&upper, 200, &second).open);
            assert!(
                s.files
                    .break_handles_at(&upper, 200, &second, true)
                    .is_none()
            );
            first.set_delete_pending(true);
            assert!(s.files.delete_pending_at(&upper));
            assert!(first.release(false).is_none());
            assert!(!s.files.files().nodes.contains_key(&FileKey::Index(100)));
            assert!(second.delete_pending());
            let pending = second.release(false).unwrap();
            let replacement = FileRef::register(&s, &info(300), &path.path, OpenRequest::default())
                .unwrap()
                .0;
            assert!(!replacement.delete_pending());
            assert!(replacement.release(false).is_none());
            s.files.rename_paths(
                &link("dir"),
                &link("moved"),
                FileKey::Path("dir".into()),
                true,
                true,
            );
            assert_eq!(
                pending.link_target(),
                Some((p("moved\\link"), 200, true, vec![]))
            );
            drop(pending.run());
            assert!(s.files.is_empty());
        }
    }

    #[test]
    fn a_renamed_open_inherits_the_closing_symlinks_disposition() {
        let s = share();
        let mut from = link("from");
        from.symlink_index = Some(10);
        let mut to = link("to");
        to.symlink_index = Some(20);
        let register = |index, link: &LinkPath| {
            FileRef::register(&s, &info(index), link.clone(), OpenRequest::default())
                .unwrap()
                .0
        };
        let source = register(100, &from);
        let pending = register(200, &to).release(true).unwrap();
        s.files.rename_paths(&from, &to, source.key(), false, true);
        assert!(pending.link_target().is_none());
        drop(pending);
        assert!(source.delete_pending());
        let last = source.release(false).unwrap();
        assert_eq!(last.link_target(), Some((p("to"), 20, true, vec![])));
        drop(last);
        assert!(s.files.is_empty());
    }

    #[test]
    fn symlink_marks_follow_only_the_renamed_entry() {
        let s = share();
        let mut a = link("a");
        a.symlink_index = Some(10);
        let mut b = link("b");
        b.symlink_index = Some(10);
        let mut moved = link("moved");
        moved.symlink_index = Some(10);
        let register = |path: &LinkPath| {
            FileRef::register(&s, &info(100), path.clone(), OpenRequest::default())
                .unwrap()
                .0
        };
        let source = register(&a);
        let sibling = register(&b);
        source.set_delete_pending(true);
        s.files.rename_paths(&a, &moved, source.key(), false, false);
        assert!(!s.files.delete_pending_at(&a));
        assert!(s.files.delete_pending_at(&moved));
        assert!(!sibling.delete_pending());
        let closing = sibling.release(true).unwrap();
        s.files.rename_paths(&moved, &b, source.key(), false, false);
        assert!(closing.link_target().is_none());
        drop(closing);
        assert!(source.delete_pending());
        let last = source.release(false).unwrap();
        assert_eq!(last.link_target(), Some((p("b"), 10, true, vec![])));
        drop(last);
        assert!(s.files.is_empty());
    }

    #[test]
    fn symlink_aliases_share_a_mark_across_parent_id_changes() {
        let s = share();
        let mut dir = info(7);
        dir.is_directory = true;
        let parent = FileRef::register(&s, &dir, link("dir"), OpenRequest::default())
            .unwrap()
            .0;
        let register = |name, parent| {
            let mut path = link(name);
            path.ancestors = vec![parent];
            path.symlink_index = Some(10);
            FileRef::register(&s, &info(100), path, OpenRequest::default())
                .unwrap()
                .0
        };
        let first = register("dir\\link", 7);
        let alias = register("alias\\LINK", 7);
        let sibling = register("other\\link", 8);
        first.set_delete_pending(true);
        parent.refresh_identity(9);
        assert!(alias.delete_pending());
        assert!(!sibling.delete_pending());
        assert!(first.release(false).is_none());
        let closing = alias.release(false).unwrap();
        parent.refresh_identity(11);
        assert_eq!(
            closing.link_target(),
            Some((p("dir\\link"), 10, true, vec![11]))
        );
        drop(closing);
        assert!(sibling.release(false).is_none());
        assert!(parent.release(false).is_none());
        assert!(s.files.is_empty());
    }

    #[test]
    fn a_pending_delete_dropped_before_it_runs_frees_the_name() {
        let s = share();
        let a = open(&s, "f", DELETE, ALL).unwrap();
        a.set_delete_pending(true);
        let pending = a.release(false).expect("last close removes the file");
        drop(pending.run());
        assert!(s.files.files().is_empty());
        assert!(open(&s, "f", FILE_READ_DATA, ALL).is_ok());
    }

    #[tokio::test]
    async fn cancelling_a_delete_waiting_for_a_rename_frees_the_name() {
        let s = share();
        let path = p("d\\f");
        let open = FileRef::register(&s, &info(0), &path, Sharing::default().into())
            .unwrap()
            .0;
        let _rename = s.files.rename_lock().await;
        let pending = open.release(true).unwrap();
        let mut removal = Box::pin(pending.run());
        tokio::select! {
            biased;
            () = &mut removal => panic!("delete passed the rename lock"),
            () = std::future::ready(()) => {}
        }
        assert!(!s.files.path_is_open(&path, false));
        assert!(!s.files.open_below(&p("d"), 0, false));
        assert!(s.files.delete_pending_at(&LinkPath::from(&path)));
        drop(removal);
        assert!(s.files.files().is_empty());
    }

    #[tokio::test]
    async fn cancelling_a_link_removal_keeps_the_mark_for_a_renamed_open() {
        let s = share();
        let source = open(&s, "source", DELETE, ALL).unwrap();
        let target = open(&s, "target", DELETE, ALL).unwrap();
        let _rename = s.files.rename_lock().await;
        let pending = target.release(true).unwrap();
        s.files.rename_paths(
            &link("source"),
            &link("target"),
            FileKey::Index(7),
            false,
            false,
        );
        drop(pending);
        assert!(source.delete_pending());
        let last = source.release(false).expect("last close owns the removal");
        drop(last);
        assert!(s.files.files().is_empty());
    }

    #[tokio::test]
    async fn a_renamed_open_can_clear_the_mark_before_unlink_resumes() {
        let files = MemFsBackend::new().with_file("target", b"data");
        let s = share_on(files.clone());
        let source = open(&s, "source", DELETE, ALL).unwrap();
        let target = open(&s, "target", DELETE, ALL).unwrap();
        let guard = s.files.rename_lock().await;
        let pending = target.release(true).unwrap();
        s.files.rename_paths(
            &link("source"),
            &link("target"),
            FileKey::Index(7),
            false,
            false,
        );
        source.set_delete_pending(false);
        assert!(!source.delete_pending());
        drop(guard);
        pending.run().await;
        assert!(source.release(false).is_none());
        assert_eq!(files.contents("target").unwrap(), b"data");
        assert!(s.files.files().is_empty());
    }

    #[tokio::test]
    async fn merged_link_marks_leave_one_removal_for_the_last_close() {
        let files = MemFsBackend::new().with_file("B", b"data");
        let s = share_on(files.clone());
        let source = open(&s, "a", DELETE, ALL).unwrap();
        let target = open(&s, "B", DELETE, ALL).unwrap();
        target.set_delete_pending(true);
        let guard = s.files.rename_lock().await;
        source.set_delete_pending(true);
        s.files
            .rename_paths(&link("a"), &link("b"), FileKey::Index(7), false, false);
        drop(guard);
        assert!(target.release(false).is_none());
        source.release(false).unwrap().run().await;
        assert!(files.contents("B").is_none());
        assert!(s.files.files().is_empty());
    }

    #[tokio::test]
    async fn a_superseded_link_removal_cannot_clear_the_surviving_mark() {
        let files = MemFsBackend::new().with_file("b", b"data");
        let s = share_on(files.clone());
        let source = open(&s, "a", DELETE, ALL).unwrap();
        let target = open(&s, "b", DELETE, ALL).unwrap();
        let guard = s.files.rename_lock().await;
        let first = target.release(true).unwrap();
        let second = source.release(true).unwrap();
        s.files
            .rename_paths(&link("a"), &link("b"), FileKey::Index(7), false, false);
        drop(guard);
        let (owner, superseded) = if first.link_target().is_some() {
            (first, second)
        } else {
            (second, first)
        };
        superseded.run().await;
        assert_eq!(files.contents("b").unwrap(), b"data");
        assert!(s.files.delete_pending_at(&link("b")));
        owner.run().await;
        assert!(files.contents("b").is_none());
        assert!(s.files.files().is_empty());
    }

    #[test]
    fn pending_children_follow_a_moved_symlink_but_direct_children_stay() {
        let mut from = link("dir\\link");
        from.symlink_index = Some(5);
        let s = share();
        let mut via = link("alias\\link\\f");
        via.traversed_symlinks = vec![(6, 2), (5, 1)];
        via.ancestors = vec![2];
        via.resolved = Some(p("dir\\f"));
        let mut direct = link("dir\\g");
        direct.ancestors = vec![2];
        let pending = |path, index| {
            let (file, _) =
                FileRef::register(&s, &info(index), path, OpenRequest::default()).unwrap();
            file.release(true).unwrap()
        };
        let child = pending(via, 7);
        let other = pending(direct, 8);
        s.files.rename_paths(
            &from,
            &link("moved"),
            FileKey::Path("dir\\link".into()),
            true,
            true,
        );
        assert_eq!(
            child.link_target(),
            Some((p("moved\\f"), 7, false, vec![2]))
        );
        assert_eq!(other.link_target(), Some((p("dir\\g"), 8, false, vec![2])));
    }

    #[test]
    fn renaming_a_replacement_leaves_the_original_child_at_its_registered_path() {
        let mut child = link("d\\sub\\f");
        child.ancestors = vec![2, 4];
        let change = PathChange {
            from: &link("d"),
            to: &link("e"),
            dir_index: 3,
            directory: true,
            case_sensitive: true,
        };
        assert!(!change.apply(&mut child, false));
        assert_eq!(child.path, p("d\\sub\\f"));
    }

    #[test]
    fn moving_the_parent_of_a_relative_link_keeps_the_resolved_file() {
        let mut file = link("dir\\sub\\link\\f.txt");
        file.ancestors = vec![2, 4];
        file.resolved = Some(p("dir\\other\\f.txt"));
        let change = PathChange {
            from: &link("dir\\sub"),
            to: &link("moved"),
            dir_index: 3,
            directory: true,
            case_sensitive: true,
        };
        assert!(change.apply(&mut file, false));
        assert_eq!(file.path, p("dir\\other\\f.txt"));
        assert_eq!(file.resolved, None);
        assert_eq!(file.ancestors, [2, 4]);
    }

    #[tokio::test]
    async fn closing_links_and_streams_follow_a_directory_hidden_by_an_alias() {
        let s = share();
        let guard = s.files.rename_lock().await;
        let mut base = link("alias\\file");
        base.ancestors = vec![2, 3];
        base.resolved = Some(p("dir\\sub\\file"));
        let stream = OpenRequest {
            stream: Some("s".parse().unwrap()),
            ..OpenRequest::default()
        };
        let (file, _) =
            FileRef::register(&s, &info(7), base.clone(), OpenRequest::default()).unwrap();
        let (stream, _) = FileRef::register(&s, &info(7), base, stream).unwrap();
        file.set_delete_pending(true);
        assert!(file.release(false).is_none());
        let pending = stream.release(true).unwrap();
        let mut to = link("parent\\moved");
        to.ancestors = vec![9];
        s.files
            .rename_paths(&link("dir"), &to, FileKey::Index(2), true, true);
        s.files.rename_paths(
            &link("parent"),
            &link("other"),
            FileKey::Index(9),
            true,
            true,
        );
        let moved = p("other\\moved\\sub\\file");
        assert_eq!(
            pending.stream_target(&"s".parse().unwrap()),
            Some((moved.clone(), 7))
        );
        assert_eq!(
            pending.link_target(),
            Some((moved, 7, false, vec![9, 2, 3]))
        );
        drop(pending);
        drop(guard);
        assert!(s.files.files().is_empty());
    }

    #[tokio::test]
    async fn a_closing_stream_follows_its_link_through_a_parent_rename() {
        let files = MemFsBackend::new()
            .with_dir("e")
            .with_file("e\\b", b"data")
            .with_stream("e\\b", "s", b"stream");
        let s = share_on(files.clone());
        let other = open(&s, "a", DELETE, ALL).unwrap();
        let request = OpenRequest {
            stream: Some("s".parse().unwrap()),
            ..OpenRequest::default()
        };
        let (stream, _) = FileRef::register(&s, &info(7), &p("d\\b"), request).unwrap();
        let guard = s.files.rename_lock().await;
        let pending = stream.release(true).unwrap();
        s.files.rename_paths(
            &link("d"),
            &link("e"),
            FileKey::Path("d".into()),
            true,
            false,
        );
        drop(guard);
        pending.run().await;
        assert!(files.stream_names("e\\b").is_empty());
        assert!(other.release(false).is_none());
        assert!(s.files.files().is_empty());
    }

    #[tokio::test]
    async fn cancelling_one_link_removal_keeps_the_other_after_a_parent_rename() {
        let s = share_on(MemFsBackend::new().with_dir("e").with_file("e\\b", b"data"));
        let a = open(&s, "d\\a", DELETE, ALL).unwrap();
        let b = open(&s, "d\\b", DELETE, ALL).unwrap();
        let guard = s.files.rename_lock().await;
        let first = a.release(true).unwrap();
        let second = b.release(true).unwrap();
        assert!(s.files.delete_pending_at(&link("d\\a")));
        assert!(s.files.delete_pending_at(&link("d\\b")));
        s.files.rename_paths(
            &link("d"),
            &link("e"),
            FileKey::Path("d".into()),
            true,
            false,
        );
        drop(first);
        assert!(!s.files.delete_pending_at(&link("e\\a")));
        assert!(s.files.delete_pending_at(&link("E\\B")));
        drop(guard);
        second.run().await;
        assert!(s.files.files().is_empty());
        assert!(matches!(
            s.backend.open(&p("e\\b"), OpenOptions::default()).await,
            Err(SmbError::NotFound)
        ));
    }

    #[test]
    fn a_dropped_open_leaves_the_table() {
        let s = share();
        let a = open(&s, "f", FILE_READ_DATA | FILE_WRITE_DATA, 0).unwrap();
        a.lock_range(0, 10, true, CAP).unwrap();
        drop(a);
        assert!(s.files.files().is_empty());
        let b = open(&s, "f", FILE_READ_DATA, ALL).unwrap();
        b.lock_range(0, 10, true, CAP).unwrap();
    }

    #[tokio::test]
    async fn dropping_the_last_open_of_a_delete_pending_file_removes_it() {
        let s = share_on(MemFsBackend::new().with_file("f", b"x"));
        let a = open(&s, "f", DELETE, ALL).unwrap();
        a.set_delete_pending(true);
        drop(a);
        for _ in 0..100 {
            if s.files.files().is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(s.files.files().is_empty());
        let missing = s.backend.open(&p("f"), OpenOptions::default()).await;
        assert!(matches!(missing, Err(SmbError::NotFound)));
    }

    #[test]
    fn undo_lock_wakes_a_waiter_before_its_first_poll() {
        let s = share();
        let a = open(&s, "f", FILE_WRITE_DATA, ALL).unwrap();
        let b = open(&s, "f", FILE_WRITE_DATA, ALL).unwrap();
        a.lock_range(0, 10, true, CAP).unwrap();
        let Ok(Some(LockWait::Range(wait))) = b.lock_range_or_wait(0, 10, true, CAP, || Ok(()))
        else {
            panic!("expected a range conflict");
        };
        a.undo_lock(0, 10, true);
        assert!(wait.has_changed().unwrap());
        b.lock_range(0, 10, true, CAP).unwrap();
    }

    #[test]
    fn byte_range_locks_follow_the_conflict_rules() {
        let s = share();
        let a = open(&s, "f", FILE_READ_DATA | FILE_WRITE_DATA, ALL).unwrap();
        let b = open(&s, "f", FILE_READ_DATA | FILE_WRITE_DATA, ALL).unwrap();
        a.lock_range(0, 50, true, CAP).unwrap();
        assert_eq!(
            b.lock_range(10, 5, true, CAP),
            Err(ntstatus::STATUS_LOCK_NOT_GRANTED)
        );
        assert_eq!(
            b.lock_range(49, 1, false, CAP),
            Err(ntstatus::STATUS_LOCK_NOT_GRANTED)
        );
        assert_eq!(
            a.lock_range(0, 50, true, CAP),
            Err(ntstatus::STATUS_LOCK_NOT_GRANTED)
        );
        // The owner reads and writes its own exclusive range.
        assert_eq!(a.check_io(0, 10, true), Ok(()));
        assert_eq!(
            b.check_io(0, 10, false),
            Err(ntstatus::STATUS_FILE_LOCK_CONFLICT)
        );
        assert_eq!(b.check_io(50, 10, true), Ok(()));

        b.lock_range(100, 10, false, CAP).unwrap();
        a.lock_range(105, 10, false, CAP).unwrap();
        assert_eq!(a.check_io(100, 1, false), Ok(()));
        // A shared lock blocks writes from every open, its owner included.
        assert_eq!(
            b.check_io(100, 1, true),
            Err(ntstatus::STATUS_FILE_LOCK_CONFLICT)
        );

        assert_eq!(
            b.unlock_range(0, 50),
            Err(ntstatus::STATUS_RANGE_NOT_LOCKED)
        );
        assert_eq!(
            a.unlock_range(0, 49),
            Err(ntstatus::STATUS_RANGE_NOT_LOCKED)
        );
        a.unlock_range(0, 50).unwrap();
        assert_eq!(b.check_io(0, 10, false), Ok(()));

        assert_eq!(
            a.lock_range(u64::MAX, 2, true, CAP),
            Err(ntstatus::STATUS_INVALID_LOCK_RANGE)
        );
        a.lock_range(u64::MAX, 1, true, CAP).unwrap();
        // Closing an open drops its locks.
        assert!(a.release(false).is_none());
        b.lock_range(105, 10, true, CAP).unwrap_err();
        b.lock_range(0, 100, true, CAP).unwrap();
    }

    #[test]
    fn locks_per_open_stop_at_the_limit() {
        let s = share();
        let a = open(&s, "f", FILE_WRITE_DATA, ALL).unwrap();
        let b = open(&s, "f", FILE_WRITE_DATA, ALL).unwrap();
        a.lock_range(0, 10, true, 2).unwrap();
        a.lock_range(10, 10, true, 2).unwrap();
        assert_eq!(
            a.lock_range(20, 10, true, 2),
            Err(ntstatus::STATUS_INSUFFICIENT_RESOURCES)
        );
        // The limit counts this open's locks only.
        b.lock_range(20, 10, true, 2).unwrap();
        a.unlock_range(0, 10).unwrap();
        a.lock_range(30, 10, true, 2).unwrap();
    }

    #[test]
    fn zero_length_ranges() {
        let s = share();
        let a = open(&s, "f", FILE_WRITE_DATA, ALL).unwrap();
        let b = open(&s, "f", FILE_WRITE_DATA, ALL).unwrap();
        a.lock_range(0, 0, true, CAP).unwrap();
        b.lock_range(0, 0, true, CAP).unwrap();
        assert_eq!(b.check_io(0, 10, true), Ok(()));
        a.lock_range(10, 0, true, CAP).unwrap();
        assert_eq!(b.check_io(10, 0, true), Ok(()));
        assert_eq!(
            b.check_io(5, 10, true),
            Err(ntstatus::STATUS_FILE_LOCK_CONFLICT)
        );
    }

    #[test]
    fn live_directory_rename_rebases_open_children_and_delete_marks() {
        let s = share();
        let register = |name, index, directory| {
            let mut entry = info(0);
            entry.is_directory = directory;
            let identity = OpenIdentity {
                index,
                _hold: Box::new(()),
            };
            FileRef::register_with_claim(
                &s,
                &entry,
                link(name),
                OpenRequest::default(),
                None,
                Some(identity),
            )
            .unwrap()
            .0
        };
        let dir = register("dir", 1, true);
        let child = register("dir\\child", 2, false);
        child.set_delete_pending(true);
        s.files
            .rename_paths(&dir.link(), &link("moved"), dir.key(), true, false);
        assert_eq!(dir.path(), p("moved"));
        assert_eq!(child.path(), p("moved\\child"));
        let pending = child.release(false).unwrap();
        assert_eq!(
            pending.link_target(),
            Some((p("moved\\child"), 2, false, vec![]))
        );
    }

    #[test]
    fn renames_move_names_and_path_keys() {
        let s = share();
        let a = FileRef::register(
            &s,
            &info(0),
            &p("d\\f"),
            Sharing {
                access: FILE_WRITE_DATA,
                share: 0,
            }
            .into(),
        )
        .unwrap()
        .0;
        s.files.rename_paths(
            &link("d"),
            &link("e"),
            FileKey::Path("d".into()),
            true,
            false,
        );
        assert!(s.files.path_is_open(&p("E\\F"), false));
        assert!(!s.files.path_is_open(&p("d\\f"), false));
        let conflict = FileRef::register(
            &s,
            &info(0),
            &p("e\\f"),
            Sharing {
                access: FILE_READ_DATA,
                share: ALL,
            }
            .into(),
        );
        assert_eq!(
            conflict.err().map(|r| r.status),
            Some(ntstatus::STATUS_SHARING_VIOLATION)
        );
        a.set_delete_pending(true);
        assert!(s.files.delete_pending_at(&link("e\\f")));
        let pending = a.release(false).expect("pending removal");
        assert_eq!(pending.link_target(), Some((p("e\\f"), 0, false, vec![])));
        drop(pending);
        assert!(s.files.files().is_empty());
    }
}
