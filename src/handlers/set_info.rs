//! SET_INFO handler.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::proto::header::Smb2Header;
use crate::proto::messages::{InfoType, SetInfoRequest, SetInfoResponse};

use crate::access_mask::{
    DELETE, FILE_APPEND_DATA, FILE_READ_DATA, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
};
use crate::backend::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_TEMPORARY, FileInfo, FileTimes, Handle, OpenIntent,
    OpenOptions, RenameOutcome, RenameWait, RetryRename, ShareBackend, VALID_SET_ATTRIBUTES,
};
use crate::conn::pending::{Stop, StopReceiver, stopped};
use crate::conn::state::{Connection, FixedTimes, Open};
use crate::dispatch::HandlerResponse;
use crate::ea;
use crate::error::{SmbError, SmbResult};
use crate::files::{
    BreakWait, CONTENT_CHANGED, Change, FileRef, LinkPath, MAX_BREAK_WAIT, STREAM_BASE_CHANGED,
    STREAM_CHANGED, Trigger,
};
use crate::handlers::create::{
    FILE_NO_INTERMEDIATE_BUFFERING, FILE_SEQUENTIAL_ONLY, SETTABLE_MODE,
};
use crate::handlers::shared::{lookup_open, lookup_session_tree};
use crate::handlers::{Outcome, Pending};
use crate::info_class as ic;
use crate::ntstatus;
use crate::path::{SmbPath, same_path};
use crate::proto::messages::FileId;
use crate::proto::messages::change_notify::{
    FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_MODIFIED_STREAM, FILE_ACTION_REMOVED,
    FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME, FILE_NOTIFY_CHANGE_ATTRIBUTES,
    FILE_NOTIFY_CHANGE_CREATION, FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
    FILE_NOTIFY_CHANGE_LAST_ACCESS, FILE_NOTIFY_CHANGE_LAST_WRITE,
};
use crate::server::{ServerState, ShareBindings};
use crate::stream::{
    StreamHandle, StreamName, StreamPart, StreamType, parse_create_name, parse_stream_target,
    stream_error, unsupported,
};
use crate::utils::utf16le_to_units;
use tokio::sync::RwLock;
use tracing::{debug, warn};

/// Classes MS-FSCC 2.4 lists as settable: Basic, Rename, Link, Disposition,
/// Position, FullEa, Mode, Allocation, EndOfFile, Pipe, Quota,
/// ValidDataLength, ShortName, DispositionEx and RenameEx.
const SETTABLE_CLASSES: [u8; 15] = [4, 10, 11, 13, 14, 15, 16, 19, 20, 23, 32, 39, 40, 64, 65];

/// File information classes SET_INFO applies.
enum Class {
    Basic,
    Mode,
    EndOfFile,
    Disposition,
    Rename,
    Allocation,
    FullEa,
}

pub async fn handle(
    _server: &Arc<ServerState>,
    conn: &Arc<Connection>,
    hdr: &Smb2Header,
    body: &[u8],
    retained: usize,
) -> Outcome {
    match set(conn, hdr, body).await {
        Ok(response) => Outcome::Done(response),
        Err((wait, rename)) => wait_for_rename(conn, hdr, wait, rename, retained),
    }
}

/// Applies the SET_INFO request, or returns the rename that has to wait for
/// a lease break first.
async fn set(
    conn: &Arc<Connection>,
    hdr: &Smb2Header,
    body: &[u8],
) -> Result<HandlerResponse, (BreakWait, Rename)> {
    let req = match SetInfoRequest::parse(body) {
        Ok(r) => r,
        Err(_) => return Ok(HandlerResponse::err(ntstatus::STATUS_INVALID_PARAMETER)),
    };
    let tree_arc = match lookup_session_tree(conn, hdr).await {
        Ok(t) => t,
        Err(s) => return Ok(HandlerResponse::err(s)),
    };
    let open_arc = match lookup_open(&tree_arc, req.file_id).await {
        Some(o) => o,
        None => return Ok(HandlerResponse::err(ntstatus::STATUS_FILE_CLOSED)),
    };
    let share = Arc::clone(&tree_arc.read().await.share);
    let is_disposition = req.info_type == InfoType::File as u8
        && matches!(
            req.file_information_class,
            ic::FILE_DISPOSITION_INFORMATION | ic::FILE_DISPOSITION_INFORMATION_EX
        );
    if req.buffer_length == 0 && !is_disposition {
        return Ok(HandlerResponse::err(ntstatus::STATUS_INVALID_PARAMETER));
    }
    let info_type = match InfoType::from_u8(req.info_type) {
        Some(t) => t,
        None => return Ok(HandlerResponse::err(ntstatus::STATUS_INVALID_INFO_CLASS)),
    };
    // A link of a named stream fails with STATUS_INVALID_PARAMETER (MS-FSA
    // 2.1.5.15.7), as does everything else not served on one.
    let unsupported = unsupported(open_arc.read().await.on_stream);
    if !matches!(info_type, InfoType::File) {
        return Ok(HandlerResponse::err(unsupported));
    }

    // MS-SMB2 3.3.5.21.1: access each class needs from Open.GrantedAccess.
    // Other classes MS-FSCC 2.4 marks settable are not supported; the rest
    // cannot be set.
    let (class, required) = match req.file_information_class {
        ic::FILE_BASIC_INFORMATION => (Class::Basic, FILE_WRITE_ATTRIBUTES),
        ic::FILE_MODE_INFORMATION => (Class::Mode, 0),
        ic::FILE_DISPOSITION_INFORMATION | ic::FILE_DISPOSITION_INFORMATION_EX => {
            (Class::Disposition, DELETE)
        }
        ic::FILE_RENAME_INFORMATION => (Class::Rename, DELETE),
        ic::FILE_END_OF_FILE_INFORMATION => (Class::EndOfFile, FILE_WRITE_DATA),
        ic::FILE_ALLOCATION_INFORMATION => (Class::Allocation, FILE_WRITE_DATA),
        ic::FILE_FULL_EA_INFORMATION => (Class::FullEa, FILE_WRITE_EA),
        class if SETTABLE_CLASSES.contains(&class) => {
            return Ok(HandlerResponse::err(unsupported));
        }
        _ => return Ok(HandlerResponse::err(ntstatus::STATUS_INVALID_INFO_CLASS)),
    };
    if open_arc.read().await.granted_access & required != required {
        return Ok(HandlerResponse::err(ntstatus::STATUS_ACCESS_DENIED));
    }
    let buffer = req.buffer;
    let result = match class {
        Class::Basic => {
            if buffer.len() < 36 {
                return Ok(HandlerResponse::err(ntstatus::STATUS_INFO_LENGTH_MISMATCH));
            }
            let time = |at: usize| i64::from_le_bytes(buffer[at..at + 8].try_into().unwrap());
            let times = [time(0), time(8), time(16), time(24)];
            let attributes = u32::from_le_bytes(buffer[32..36].try_into().unwrap());
            let changed = set_basic_info(&mut *open_arc.write().await, times, attributes).await;
            match changed {
                Ok((filter, restored)) => {
                    report_modified(&share, &open_arc, filter).await;
                    restored.map_err(|e| e.to_nt_status())
                }
                Err(status) => Err(status),
            }
        }
        Class::Mode => set_mode(&mut *open_arc.write().await, &buffer),
        Class::EndOfFile | Class::Allocation => {
            if buffer.len() < 8 {
                return Ok(HandlerResponse::err(ntstatus::STATUS_INFO_LENGTH_MISMATCH));
            }
            let size = u64::from_le_bytes(buffer[0..8].try_into().unwrap());
            truncate(&share, &open_arc, size, matches!(class, Class::Allocation)).await
        }
        Class::FullEa => set_eas(&share, &*open_arc.read().await, &buffer).await,
        Class::Disposition => {
            let delete = if req.file_information_class == ic::FILE_DISPOSITION_INFORMATION_EX {
                let Some(flags) = buffer.first_chunk::<4>() else {
                    return Ok(HandlerResponse::err(ntstatus::STATUS_INFO_LENGTH_MISMATCH));
                };
                match u32::from_le_bytes(*flags) {
                    0 => false,
                    1 => true,
                    _ => return Ok(HandlerResponse::err(unsupported)),
                }
            } else {
                let Some(&flag) = buffer.first() else {
                    return Ok(HandlerResponse::err(ntstatus::STATUS_INFO_LENGTH_MISMATCH));
                };
                flag != 0
            };
            // A directory is marked and its watches ended under one name,
            // with no rename in between.
            let is_directory = open_arc.read().await.is_directory;
            let names = if delete && is_directory {
                Some(share.files.names_lock().await)
            } else {
                None
            };
            let open = open_arc.read().await;
            let marks_stream = delete && open.on_stream && !open.delete_pending();
            let result = set_disposition(&share, &open, delete).await;
            if result.is_ok() && names.is_some() {
                end_watches_of_deleted(&share, &open);
            }
            drop(open);
            drop(names);
            // The deletion of a named stream is reported once, as a change
            // of the stream, when it is marked.
            if result.is_ok() && marks_stream {
                report_stream(&share, &open_arc, None).await;
            }
            result
        }
        Class::Rename => {
            // FILE_RENAME_INFORMATION layout (MS-FSCC §2.4.37):
            //   ReplaceIfExists (1) | Reserved (7) | RootDirectory (8) | FileNameLength (4) | FileName...
            if buffer.len() < 20 {
                return Ok(HandlerResponse::err(ntstatus::STATUS_INFO_LENGTH_MISMATCH));
            }
            if buffer[8..16] != [0; 8] {
                return Ok(HandlerResponse::err(ntstatus::STATUS_INVALID_PARAMETER));
            }
            let name_len = u32::from_le_bytes(
                buffer[16..20]
                    .try_into()
                    .expect("the length check above covers these bytes"),
            );
            let Some(name_bytes) = usize::try_from(name_len)
                .ok()
                .and_then(|len| buffer.get(20..)?.get(..len))
            else {
                return Ok(HandlerResponse::err(ntstatus::STATUS_INFO_LENGTH_MISMATCH));
            };
            let units = match utf16le_to_units(name_bytes) {
                Some(u) => u,
                None => return Ok(HandlerResponse::err(ntstatus::STATUS_OBJECT_NAME_INVALID)),
            };
            let replace = buffer[0] != 0;
            // MS-FSA 2.1.5.15.12: a name that starts with `:` renames a
            // stream of the file, and a named stream is renamed to nothing
            // else.
            if share.named_streams && units.first() == Some(&u16::from(b':')) {
                rename_stream(&share, &open_arc, &units, replace).await
            } else if open_arc.read().await.on_stream {
                return Ok(HandlerResponse::err(ntstatus::STATUS_INVALID_PARAMETER));
            } else {
                let new_path = match parse_create_name(&units) {
                    Ok((p, StreamPart::None)) => p,
                    _ => return Ok(HandlerResponse::err(ntstatus::STATUS_OBJECT_NAME_INVALID)),
                };
                let mut rename = Rename {
                    share,
                    expected_source_index: None,
                    file_id: req.file_id,
                    to: new_path,
                    replace,
                    retry: RenameWait::default(),
                };
                return rename
                    .run(conn, hdr, Stage::Start, None)
                    .await
                    .map_err(|wait| (wait, rename));
            }
        }
    };

    if let Err(status) = result {
        return Ok(HandlerResponse::err(status));
    }
    Ok(set_info_ok())
}

/// Reports a change through `open_arc` that matches the filter bits
/// `filter`, if any, as MODIFIED, when the share has watches. The open's
/// name is read under the share's names lock, taken with the open
/// unlocked, so it is current.
async fn report_modified(share: &ShareBindings, open_arc: &RwLock<Open>, filter: u32) {
    if filter == 0 || share.watches.is_empty() {
        return;
    }
    let _names = share.files.names_lock().await;
    let named = open_arc
        .read()
        .await
        .file
        .as_ref()
        .map(FileRef::notify_path);
    if let Some((path, ancestors)) = named {
        share.watches.report(&[Change {
            path: &path,
            ancestors: &ancestors,
            stream: None,
            action: FILE_ACTION_MODIFIED,
            filter,
            seen: true,
        }]);
    }
}

/// Reports a size change through `open_arc` when `resized`, once; Windows
/// reports a truncation twice. A named stream resized reports a change of
/// the stream, and of the file's times, and again as the open closes.
async fn report_resized(share: &ShareBindings, open_arc: &RwLock<Open>, resized: bool) {
    if !resized {
        return;
    }
    if open_arc.read().await.on_stream {
        report_stream(share, open_arc, Some(STREAM_BASE_CHANGED)).await;
    } else {
        report_modified(share, open_arc, CONTENT_CHANGED).await;
    }
}

/// Reports a change of the named stream `open_arc` is on as
/// MODIFIED_STREAM, after a change of the file that matches `file_filter`
/// as MODIFIED, when the share has watches. The names are read under the
/// share's names lock, taken with the open unlocked, so they are current.
async fn report_stream(share: &ShareBindings, open_arc: &RwLock<Open>, file_filter: Option<u32>) {
    if share.watches.is_empty() {
        return;
    }
    let _names = share.files.names_lock().await;
    let named = open_arc
        .read()
        .await
        .file
        .as_ref()
        .map(|file| (file.notify_path(), file.stream()));
    let Some(((path, ancestors), stream @ Some(_))) = named else {
        return;
    };
    let mut changes = Vec::with_capacity(2);
    if let Some(filter) = file_filter {
        changes.push(Change {
            path: &path,
            ancestors: &ancestors,
            stream: None,
            action: FILE_ACTION_MODIFIED,
            filter,
            seen: true,
        });
    }
    changes.push(Change {
        path: &path,
        ancestors: &ancestors,
        stream: stream.as_ref(),
        action: FILE_ACTION_MODIFIED_STREAM,
        filter: STREAM_CHANGED,
        seen: false,
    });
    share.watches.report(&changes);
}

/// A FileRenameInformation request.
struct Rename {
    share: Arc<ShareBindings>,
    expected_source_index: Option<u64>,
    file_id: FileId,
    to: SmbPath,
    replace: bool,
    retry: RenameWait,
}

impl Rename {
    async fn run(
        &mut self,
        conn: &Arc<Connection>,
        hdr: &Smb2Header,
        stage: Stage,
        mut stop: Option<&mut StopReceiver>,
    ) -> Result<HandlerResponse, BreakWait> {
        while !self.retry.expired() {
            let result = {
                let attempt = tokio::select! {
                    biased;
                    why = rename_stop(&mut stop) => match why {
                        Stop::Cancelled => return Ok(HandlerResponse::err(ntstatus::STATUS_CANCELLED)),
                        Stop::Retry => continue,
                    },
                    () = self.retry.elapsed() => break,
                    prepared = prepare_rename(conn, hdr, self, stage) => prepared,
                };
                // A submitted rename may commit even after cancellation or timeout.
                match attempt {
                    Ok(ready) => commit_rename(self, ready).await,
                    Err(error) => Err(error),
                }
            };
            match result {
                Ok(()) => return Ok(set_info_ok()),
                Err(RenameError::Failed(status)) => return Ok(HandlerResponse::err(status)),
                Err(RenameError::Wait(wait)) => return Err(wait),
                Err(RenameError::Retry(index)) => {
                    self.expected_source_index = Some(index);
                    // The attempt dropped the share lock and its expected notifications.
                    let Some(pause) = self.retry.pause() else {
                        break;
                    };
                    tokio::select! {
                        biased;
                        why = rename_stop(&mut stop) => {
                            if why == Stop::Cancelled {
                                return Ok(HandlerResponse::err(ntstatus::STATUS_CANCELLED));
                            }
                        }
                        () = tokio::time::sleep(pause) => {}
                    }
                }
            }
        }
        Ok(HandlerResponse::err(ntstatus::STATUS_ACCESS_DENIED))
    }
}

async fn rename_stop(stop: &mut Option<&mut StopReceiver>) -> Stop {
    match stop {
        Some(rx) => stopped(rx).await,
        None => std::future::pending().await,
    }
}

/// Where a rename stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Start,
    /// The handle caching of an open target was broken. A target still
    /// open waits while that break is in progress and fails the rename
    /// once it is over.
    AfterHandleBreak,
}

/// Why the attempt could not finish.
enum RenameError {
    Failed(u32),
    Wait(BreakWait),
    Retry(u64),
}

/// Answers a rename asynchronously while the clients caching handles to
/// its target give them up. Closing the renamed open ends the wait.
fn wait_for_rename(
    conn: &Arc<Connection>,
    hdr: &Smb2Header,
    wait: BreakWait,
    mut rename: Rename,
    retained: usize,
) -> Outcome {
    let Some((op, mut stop)) = conn.pending.reserve(hdr, Some(rename.file_id), retained) else {
        warn!("too many waiting requests on the connection");
        return Outcome::Done(HandlerResponse::err(
            ntstatus::STATUS_INSUFFICIENT_RESOURCES,
        ));
    };
    let (conn, hdr) = (Arc::clone(conn), *hdr);
    // The wait ends when the break completes, which its acknowledgment
    // timer bounds. A wait that runs out with nothing changed on the
    // target, or one that outlasts [`MAX_BREAK_WAIT`], fails the rename.
    let mut started = tokio::time::Instant::now();
    let work = async move {
        let give_up = tokio::time::Instant::now() + MAX_BREAK_WAIT;
        let mut wait = wait;
        loop {
            let changed = tokio::select! {
                biased;
                why = stopped(&mut stop) => {
                    if why == Stop::Cancelled {
                        return HandlerResponse::err(ntstatus::STATUS_CANCELLED);
                    }
                    true
                }
                changed = wait.changed() => changed,
                () = tokio::time::sleep_until(give_up) => false,
            };
            rename.retry.exclude_wait(started.elapsed());
            match rename
                .run(&conn, &hdr, Stage::AfterHandleBreak, Some(&mut stop))
                .await
            {
                Ok(response) => return response,
                Err(_) if !changed => {
                    return HandlerResponse::err(ntstatus::STATUS_ACCESS_DENIED);
                }
                Err(next) => {
                    wait = next;
                    started = tokio::time::Instant::now();
                }
            }
        }
    };
    Outcome::Pending(Pending {
        op,
        work: Box::pin(work),
    })
}

fn set_info_ok() -> HandlerResponse {
    let mut buf = Vec::new();
    SetInfoResponse::default()
        .write_to(&mut buf)
        .expect("encode");
    HandlerResponse::ok(buf)
}

struct PreparedRename<'a> {
    _lock: tokio::sync::RwLockWriteGuard<'a, ()>,
    open: tokio::sync::OwnedRwLockReadGuard<Open>,
    source: LinkPath,
    destination: LinkPath,
    is_directory: bool,
    case_sensitive: bool,
    open_index: u64,
    from_id: u64,
    changes: Vec<(SmbPath, u32, u32, bool)>,
}

/// FileRenameInformation (MS-FSA 2.1.5.15.12). A directory with a file or
/// directory open below it is not renamed, and neither is an open target
/// replaced; when they are open only because clients cache their handles,
/// the first attempt breaks that caching and waits. The leases on the
/// renamed file give up handle caching; those on its named streams keep
/// theirs, and opens of its streams kept for reconnect are closed.
async fn prepare_rename<'a>(
    conn: &Arc<Connection>,
    hdr: &Smb2Header,
    rename: &'a Rename,
    stage: Stage,
) -> Result<PreparedRename<'a>, RenameError> {
    let tree_arc = lookup_session_tree(conn, hdr)
        .await
        .map_err(RenameError::Failed)?;
    let Some(open_arc) = lookup_open(&tree_arc, rename.file_id).await else {
        return Err(RenameError::Failed(ntstatus::STATUS_FILE_CLOSED));
    };
    let share = &rename.share;
    let case_sensitive = share.backend.capabilities().case_sensitive;
    let to = &rename.to;
    // An entry already at the new name, the renamed one itself when only
    // the case changes, is reported by its name as stored. It is looked up
    // only when someone watches it, and before the rename lock, so CREATEs
    // and deletes on the share do not wait for it; one that changes
    // meanwhile is reported as it was.
    let may_exist = |from: &SmbPath| {
        (rename.replace || same_path(from, to, case_sensitive))
            && !same_name(from, to, case_sensitive)
    };
    let check_source = |from: &SmbPath, file: &FileRef, index: u64, directory: bool| {
        if from.is_root() || file.delete_pending() {
            return Err(RenameError::Failed(ntstatus::STATUS_ACCESS_DENIED));
        }
        if !directory || !share.files.open_below(from, index, case_sensitive) {
            return Ok(());
        }
        let start = stage == Stage::Start;
        if let Some(wait) = share
            .files
            .break_handles_below(from, index, case_sensitive, start)
        {
            return Err(RenameError::Wait(wait));
        }
        Err(RenameError::Failed(ntstatus::STATUS_ACCESS_DENIED))
    };
    // Both the name lookup and the writer lock can wait behind an unlink.
    let named = {
        let open = open_arc.read().await;
        let Some(file) = open.file.as_ref() else {
            return Err(RenameError::Failed(ntstatus::STATUS_FILE_CLOSED));
        };
        let source = file.link();
        if rename.replace {
            let closing = share.files.closing_targets(file);
            let exact = closing
                .iter()
                .find(|entry| same_path(&entry.link.path, to, case_sensitive));
            let (target, probe) = if exact.is_some() || closing.is_empty() {
                (exact, None)
            } else {
                let probe = probe_target(share, to).await.map_err(RenameError::Failed)?;
                let alias = closing
                    .iter()
                    .find(|entry| entry.matches(&probe.link, probe.index, case_sensitive));
                (alias, Some(probe))
            };
            if let Some(target) = target {
                let index = source.symlink_index.unwrap_or_else(|| file.file_index());
                check_source(&source.path, file, index, open.is_directory)?;
                drop(open);
                if !target.pending || target.is_directory {
                    return Err(RenameError::Failed(ntstatus::STATUS_ACCESS_DENIED));
                }
                let protected = match probe {
                    Some(probe) => probe.protected,
                    None => probe_target(share, to)
                        .await
                        .map_or(Some(false), |probe| probe.protected),
                };
                return Err(pending_target(share.backend.as_ref(), to, protected).await);
            }
        }
        source.path
    };
    let replaced = if may_exist(&named) && share.watches.watching(to) {
        stored_entry(share.backend.as_ref(), to, case_sensitive).await
    } else {
        None
    };
    let lock = share.files.rename_lock().await;
    let open = open_arc.read_owned().await;
    let (Some(file), Some(handle)) = (&open.file, &open.handle) else {
        return Err(RenameError::Failed(ntstatus::STATUS_FILE_CLOSED));
    };
    let source = file.link();
    let from = &source.path;
    let is_directory = open.is_directory;
    let mut open_index = file.file_index();
    let entry_index = source.symlink_index.unwrap_or(open_index);
    check_source(from, file, entry_index, is_directory)?;
    let probe = probe_target(share, to).await.map_err(RenameError::Failed)?;
    if rename.replace {
        let target = share.files.rename_target(&probe.link, probe.index, file);
        if target.pending {
            drop(open);
            if target.is_directory {
                return Err(RenameError::Failed(ntstatus::STATUS_ACCESS_DENIED));
            }
            return Err(pending_target(share.backend.as_ref(), to, probe.protected).await);
        }
        if target.open {
            let start = stage == Stage::Start;
            if let Some(wait) = share
                .files
                .break_handles_at(&probe.link, probe.index, file, start)
            {
                return Err(RenameError::Wait(wait));
            }
            return Err(RenameError::Failed(ntstatus::STATUS_ACCESS_DENIED));
        }
    }
    // FAT can change the ID on rename. Check the live handle once, then
    // keep that ID across retries. A symlink handle describes its referent.
    let from_id = match rename
        .expected_source_index
        .or(source.symlink_index)
        .or_else(|| file.live_index())
    {
        Some(index) => index,
        None => match handle.stat().await {
            Ok(info) if info.file_index != 0 => {
                if file.identity_unconfirmed() {
                    file.refresh_identity(info.file_index);
                    open_index = file.file_index();
                }
                info.file_index
            }
            _ if file.identity_unconfirmed() => {
                return Err(RenameError::Failed(ntstatus::STATUS_ACCESS_DENIED));
            }
            _ => open_index,
        },
    };
    file.break_leases(Trigger::Handle);
    let replaced = replaced.filter(|_| may_exist(from));
    // Renaming one link of a file over another removes the source link.
    let same_entry = source.matches(&probe.link, case_sensitive);
    let links = !same_entry
        && from_id != 0
        && replaced
            .as_ref()
            .is_some_and(|entry| entry.file_index == from_id);
    let changes = if same_entry && from.file_name() == to.file_name() {
        Vec::new()
    } else {
        rename_changes(from, to, is_directory, replaced, links, case_sensitive)
    };
    Ok(PreparedRename {
        _lock: lock,
        open,
        source,
        destination: probe.link,
        is_directory,
        case_sensitive,
        open_index,
        from_id,
        changes,
    })
}

async fn commit_rename(rename: &Rename, ready: PreparedRename<'_>) -> Result<(), RenameError> {
    let PreparedRename {
        _lock,
        open,
        source,
        destination,
        is_directory,
        case_sensitive,
        open_index,
        from_id,
        changes,
    } = ready;
    let share = &rename.share;
    let from = &source.path;
    let to = &rename.to;
    let changes: Vec<Change<'_>> = changes
        .iter()
        .map(|(path, action, filter, seen)| Change {
            path,
            ancestors: match *action {
                FILE_ACTION_MODIFIED => destination
                    .notify_ancestors()
                    .split_last()
                    .map_or(&[], |(_, ids)| ids),
                _ if path == from => source.notify_ancestors(),
                _ => destination.notify_ancestors(),
            },
            stream: None,
            action: *action,
            filter: *filter,
            seen: *seen,
        })
        .collect();
    if rename.retry.expired() {
        return Err(RenameError::Failed(ntstatus::STATUS_ACCESS_DENIED));
    }
    let expected = share
        .watches
        .expect(&changes, is_directory.then_some((from, open_index)));
    let outcome = share
        .backend
        .rename_open_entry(from, to, rename.replace, from_id)
        .await
        .map_err(|e| {
            if RetryRename::matches(&e) {
                RenameError::Retry(from_id)
            } else {
                RenameError::Failed(e.to_nt_status())
            }
        })?;
    // HFS+ can decompose a new name. A case-only rename also leaves
    // the destination probe with the old spelling.
    let refreshed = if cfg!(target_os = "macos")
        && outcome == RenameOutcome::Moved
        && (to.file_name().is_some_and(|name| !name.is_ascii())
            || destination.spelling().file_name() != to.file_name())
        && let Ok(result) = share.backend.resolve_path(to).await
        && result.entry_index == from_id
    {
        let mut link = LinkPath::resolved(to, result);
        link.symlink_index = source.symlink_index;
        Some(link)
    } else if outcome == RenameOutcome::Moved && destination.symlink_index != source.symlink_index {
        let mut link = destination.clone();
        link.symlink_index = source.symlink_index;
        Some(link)
    } else {
        None
    };
    if let Some(file) = &open.file {
        let moved = share.files.rename_paths(
            &source,
            refreshed.as_ref().unwrap_or(&destination),
            file.key(),
            is_directory,
            case_sensitive,
        );
        for (old, new) in moved {
            share.watches.rename(&old, &new, open_index);
        }
        // A path lookup after the move could describe a host replacement.
        if outcome == RenameOutcome::Moved
            && source.symlink_index.is_none()
            && open_index != 0
            && let Some(handle) = &open.handle
        {
            match handle.stat().await {
                Ok(info) if info.file_index != 0 => file.refresh_identity(info.file_index),
                _ => file.remember_rename(tokio::sync::OwnedRwLockReadGuard::rwlock(&open)),
            }
        }
        file.close_kept_stream_opens();
    }
    expected.report(&share.watches, &changes);
    Ok(())
}

struct TargetProbe {
    link: LinkPath,
    index: u64,
    protected: Option<bool>,
}

async fn probe_target(share: &ShareBindings, path: &SmbPath) -> Result<TargetProbe, u32> {
    let result = share
        .backend
        .resolve_path(path)
        .await
        .map_err(|e| e.to_nt_status())?;
    Ok(TargetProbe {
        index: result.entry_index,
        protected: result
            .supported
            .then_some(result.is_directory || result.read_only),
        link: LinkPath::resolved(path, result),
    })
}

async fn file_info(backend: &dyn ShareBackend, path: &SmbPath) -> SmbResult<FileInfo> {
    let (handle, _) = backend.open(path, OpenOptions::default()).await?;
    let info = handle.stat().await;
    close(handle, path).await;
    info
}

async fn pending_target(
    backend: &dyn ShareBackend,
    path: &SmbPath,
    protected: Option<bool>,
) -> RenameError {
    let denied = match protected {
        Some(denied) => denied,
        None => match file_info(backend, path).await {
            Ok(info) => info.is_directory || info.read_only,
            Err(SmbError::NotFound | SmbError::PathNotFound) => false,
            Err(e) => return RenameError::Failed(e.to_nt_status()),
        },
    };
    RenameError::Failed(if denied {
        ntstatus::STATUS_ACCESS_DENIED
    } else {
        ntstatus::STATUS_DELETE_PENDING
    })
}

/// An entry as its directory lists it: its name as stored, and whether it
/// is a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StoredEntry {
    name: String,
    is_directory: bool,
    /// The backend's file id, `0` if it has none.
    file_index: u64,
}

/// Find the entry's stored name and type for directory notifications.
async fn stored_entry(
    backend: &dyn ShareBackend,
    path: &SmbPath,
    case_sensitive: bool,
) -> Option<StoredEntry> {
    let name = path.file_name()?;
    if case_sensitive {
        let entry = backend.resolve_path(path).await.ok()?;
        if entry.entry_index != 0 {
            return Some(StoredEntry {
                name: name.to_string(),
                is_directory: entry.is_directory,
                file_index: entry.entry_index,
            });
        }
    }
    let opts = OpenOptions {
        directory: true,
        ..OpenOptions::default()
    };
    let (handle, _) = backend.open(&path.parent()?, opts).await.ok()?;
    let entries = handle.list_dir(Some(name)).await;
    let _ = handle.close().await;
    entries
        .ok()?
        .into_iter()
        .find(|e| {
            e.info.name == name
                || (!case_sensitive && e.info.name.to_lowercase() == name.to_lowercase())
        })
        .map(|e| StoredEntry {
            name: e.info.name,
            is_directory: e.info.is_directory,
            file_index: e.info.file_index,
        })
}

/// True if renaming `from` to `to` keeps the directory and spells the name
/// exactly as before.
fn same_name(from: &SmbPath, to: &SmbPath, case_sensitive: bool) -> bool {
    let parent = |path: &SmbPath| path.parent().unwrap_or_default();
    same_path(&parent(from), &parent(to), case_sensitive) && from.file_name() == to.file_name()
}

/// The changes renaming `from` to `to` reports, as (path, action, filter,
/// seen) in order (MS-FSA 2.1.5.15.12). An entry already at the new name, which
/// the rename replaced, or the renamed entry itself when only the case of
/// its name changes, is REMOVED first under its name as stored (`stored`).
/// This follows Windows; MS-FSA instead reports a replaced target spelled
/// as stored as MODIFIED. Then a rename within one directory is
/// RENAMED_OLD_NAME and RENAMED_NEW_NAME, one into another directory
/// REMOVED and ADDED, and the directory the entry lands in is MODIFIED
/// under LAST_WRITE. A rename to the same name, or to the stored name of
/// the renamed entry, reports nothing. `seen` tells which of these a
/// backend that reports changes sees itself: not the removal of the
/// replaced entry, and when `links` names two links of one file, which the
/// backend renames by removing the source, not the new name either.
fn rename_changes(
    from: &SmbPath,
    to: &SmbPath,
    is_directory: bool,
    stored: Option<StoredEntry>,
    links: bool,
    case_sensitive: bool,
) -> Vec<(SmbPath, u32, u32, bool)> {
    if same_name(from, to, case_sensitive) {
        return Vec::new();
    }
    // Renaming an entry to its own name as stored changes nothing, however
    // the open spelled it.
    if same_path(from, to, case_sensitive)
        && stored
            .as_ref()
            .is_some_and(|entry| to.file_name() == Some(entry.name.as_str()))
    {
        return Vec::new();
    }
    let kind = |directory| {
        if directory {
            FILE_NOTIFY_CHANGE_DIR_NAME
        } else {
            FILE_NOTIFY_CHANGE_FILE_NAME
        }
    };
    let parent = |path: &SmbPath| path.parent().unwrap_or_default();
    let mut changes = Vec::with_capacity(3);
    if let Some(entry) = stored
        && let Ok(path) = parent(to).join(&entry.name)
    {
        changes.push((path, FILE_ACTION_REMOVED, kind(entry.is_directory), false));
    }
    let (old, new) = if same_path(&parent(from), &parent(to), case_sensitive) {
        (FILE_ACTION_RENAMED_OLD_NAME, FILE_ACTION_RENAMED_NEW_NAME)
    } else {
        (FILE_ACTION_REMOVED, FILE_ACTION_ADDED)
    };
    let filter = kind(is_directory);
    changes.push((from.clone(), old, filter, true));
    changes.push((to.clone(), new, filter, !links));
    // The directory the entry lands in has a new write time, which Windows
    // reports as a change of that directory.
    let into = parent(to);
    if !into.is_root() {
        changes.push((
            into,
            FILE_ACTION_MODIFIED,
            FILE_NOTIFY_CHANGE_LAST_WRITE,
            true,
        ));
    }
    changes
}

/// A FileRenameInformation name that starts with `:`, on a share that
/// serves named streams (MS-FSA 2.1.5.15.12.1): renames the stream the
/// open is on to another stream of its file. A target of another stream
/// type fails with STATUS_OBJECT_TYPE_MISMATCH; an existing target, the
/// default stream included, with STATUS_OBJECT_NAME_COLLISION, or with
/// STATUS_INVALID_PARAMETER when `replace` is set and the target is open
/// or holds data; a rename of a directory, or to the default stream that
/// a directory lacks, with STATUS_INVALID_PARAMETER. A rename to the
/// stream's own name does nothing, also from the default stream with
/// `replace`.
///
/// A named stream renamed to another name takes every open on it along.
/// A rename from or to the default stream moves data between the file and
/// the stream; the open renaming it then is on its new stream, with a new
/// handle, and is no longer durable. While other opens are on the stream,
/// the rename fails with STATUS_INVALID_PARAMETER. On the default stream
/// the open has to pass the sharing checks against the file's other opens,
/// or the rename fails with STATUS_SHARING_VIOLATION.
async fn rename_stream(
    share: &ShareBindings,
    open_arc: &RwLock<Open>,
    units: &[u16],
    replace: bool,
) -> Result<(), u32> {
    let target = parse_stream_target(units)?;
    // No CREATE runs meanwhile, so no open of the target or stream of
    // that name appears after the checks.
    let _renames = share.files.rename_lock().await;
    let mut guard = open_arc.write().await;
    let open = &mut *guard;
    let file = open.file.as_ref().ok_or(ntstatus::STATUS_FILE_CLOSED)?;
    let handle = open.handle.as_ref().ok_or(ntstatus::STATUS_FILE_CLOSED)?;
    // The type is checked first, then any rename of a directory refused.
    let kind = if open.is_directory {
        StreamType::Directory
    } else {
        StreamType::Data
    };
    if target.kind.is_some_and(|k| k != kind) {
        return Err(ntstatus::STATUS_OBJECT_TYPE_MISMATCH);
    }
    if open.is_directory {
        return Err(ntstatus::STATUS_INVALID_PARAMETER);
    }
    let (from, to) = (file.stream(), target.stream);
    match (&from, &to) {
        (Some(from), Some(to)) if from.matches(to) => return Ok(()),
        (None, None) if replace => return Ok(()),
        (None, None) => return Err(ntstatus::STATUS_OBJECT_NAME_COLLISION),
        _ => {}
    }
    let (path, ancestors) = file.notify_path();
    let file_index = file.file_index();
    let backend = share.backend.as_ref();
    let status = |e: SmbError| stream_error(e).to_nt_status();
    let _times = file.time_lock().write().await;
    let mut replaces = false;
    match &to {
        Some(to) => {
            let streams = handle.streams().await.map_err(status)?;
            let existing = streams.iter().find(|s| s.name.matches(to));
            replaces = replace && existing.is_some();
            let in_use = file.stream_in_use(to);
            if existing.is_some() || in_use {
                if !replace {
                    return Err(ntstatus::STATUS_OBJECT_NAME_COLLISION);
                }
                if in_use || existing.is_some_and(|s| s.size != 0) {
                    return Err(ntstatus::STATUS_INVALID_PARAMETER);
                }
            }
        }
        None => {
            if handle.stat().await.map_err(status)?.is_directory {
                return Err(ntstatus::STATUS_INVALID_PARAMETER);
            }
            if !replace {
                return Err(ntstatus::STATUS_OBJECT_NAME_COLLISION);
            }
            if file.others_on(None) || default_size(backend, &path).await? != 0 {
                return Err(ntstatus::STATUS_INVALID_PARAMETER);
            }
        }
    }
    if let (Some(old), Some(new)) = (&from, &to) {
        let (outcome, restored) = open
            .fixed_times
            .preserve_locked(
                handle.as_ref(),
                backend.rename_named_stream(&path, file_index, old, new, replaces),
            )
            .await
            .map_err(status)?;
        file.rename_stream(Some(old), Some(new));
        // A stream rename is reported as changes of both names and of the
        // file's times.
        let of_stream = |stream| Change {
            path: &path,
            ancestors: &ancestors,
            stream: Some(stream),
            action: FILE_ACTION_MODIFIED_STREAM,
            filter: STREAM_CHANGED,
            seen: false,
        };
        share.watches.report(&[
            of_stream(old),
            Change {
                path: &path,
                ancestors: &ancestors,
                stream: None,
                action: FILE_ACTION_MODIFIED,
                filter: STREAM_BASE_CHANGED,
                seen: true,
            },
            of_stream(new),
        ]);
        return outcome.into_result().and(restored).map_err(status);
    }
    if file.others_on(from.as_ref()) {
        return Err(ntstatus::STATUS_INVALID_PARAMETER);
    }
    if to.is_none() && !file.admitted_on_default() {
        return Err(ntstatus::STATUS_SHARING_VIOLATION);
    }
    let access = open.granted_access;
    // A rollback can recreate an empty target only if it can be opened.
    let replaced = to.as_ref().filter(|_| replaces);
    if let Some(stream) = replaced {
        let probe = reopen(backend, &path, Some(stream), access)
            .await
            .map_err(status)?;
        close(probe, &path).await;
    }
    // NTFS requires the default stream to be closed while data moves into
    // it. Reopen the destination after the move and undo it on failure.
    let move_data = async {
        match &to {
            Some(target) => {
                backend
                    .rename_default_stream(&path, file_index, target, replaces)
                    .await?
            }
            None => {
                backend
                    .rename_stream(&path, file_index, from.as_ref(), None, replace)
                    .await?
            }
        }
        match reopen(backend, &path, to.as_ref(), access).await {
            Ok(reopened) => Ok(Some(reopened)),
            Err(e) => match backend
                .rename_stream(
                    &path,
                    file_index,
                    to.as_ref(),
                    from.as_ref(),
                    from.is_none(),
                )
                .await
            {
                Ok(()) => {
                    if let Some(stream) = replaced {
                        make_empty(backend, &path, stream).await;
                    }
                    Err(e)
                }
                // The open follows the data even when it has no usable handle.
                Err(back) => {
                    warn!(error = %e, undo = %back, path = %path, "a moved stream has no handle");
                    Ok(None)
                }
            },
        }
    };
    let (reopened, restored) = open
        .fixed_times
        .preserve_locked(handle.as_ref(), move_data)
        .await
        .map_err(status)?;
    file.rename_stream(from.as_ref(), to.as_ref());
    // Data moved out of a named stream reports that stream's change now,
    // and the file's at close; data moved into one, the file's and the
    // stream's at close.
    if let Some(from) = &from {
        share.watches.report(&[Change {
            path: &path,
            ancestors: &ancestors,
            stream: Some(from),
            action: FILE_ACTION_MODIFIED_STREAM,
            filter: STREAM_CHANGED,
            seen: false,
        }]);
        open.wrote.store(true, Ordering::Release);
    } else {
        open.moved_data = true;
    }
    open.on_stream = to.is_some();
    open.durable = None;
    let old = std::mem::replace(&mut open.handle, reopened);
    if let Some(old) = old {
        close(old, &path).await;
    }
    restored.map_err(status)
}

/// Closes a backend handle the open no longer uses.
async fn close(handle: Box<dyn Handle>, path: &SmbPath) {
    if let Err(e) = handle.close().await {
        debug!(error = %e, path = %path, "backend close failed");
    }
}

/// Makes the empty named stream `stream` of the file at `path` again,
/// after moving data back out of it took the empty stream a rename
/// replaced.
async fn make_empty(backend: &dyn ShareBackend, path: &SmbPath, stream: &StreamName) {
    let opts = OpenOptions {
        intent: OpenIntent::OpenOrCreate,
        ..OpenOptions::default()
    };
    let made = match backend.open(path, OpenOptions::default()).await {
        Ok((file, _)) => backend.open_stream(file, path, stream, opts).await,
        Err(e) => Err(e),
    };
    match made {
        Ok((handle, _)) => close(handle, path).await,
        Err(e) => warn!(error = %e, path = %path, "a replaced empty stream was not made again"),
    }
}

/// The size of the default stream of the file at `path`.
async fn default_size(backend: &dyn ShareBackend, path: &SmbPath) -> Result<u64, u32> {
    let status = |e: SmbError| stream_error(e).to_nt_status();
    Ok(file_info(backend, path).await.map_err(status)?.end_of_file)
}

/// A new backend handle on `stream` of the file at `path`, the default
/// stream when `None`, for an open granted `access`. When the backend
/// refuses the write access granted with [`SmbError::AccessDenied`], for
/// example on a file made read-only since, the handle reads only.
async fn reopen(
    backend: &dyn ShareBackend,
    path: &SmbPath,
    stream: Option<&StreamName>,
    access: u32,
) -> SmbResult<Box<dyn Handle>> {
    let write = access & (FILE_WRITE_DATA | FILE_APPEND_DATA) != 0;
    let granted = OpenOptions {
        read: access & FILE_READ_DATA != 0 || !write,
        write,
        write_attributes: access & FILE_WRITE_ATTRIBUTES != 0,
        non_directory: stream.is_none(),
        ..OpenOptions::default()
    };
    let opened = open_data(backend, path, stream, granted).await;
    if !write || !matches!(opened, Err(SmbError::AccessDenied)) {
        return opened;
    }
    let reading = OpenOptions {
        read: true,
        write: false,
        ..granted
    };
    open_data(backend, path, stream, reading).await
}

/// Opens `stream` of the file at `path`, the default stream when `None`,
/// with `opts`.
async fn open_data(
    backend: &dyn ShareBackend,
    path: &SmbPath,
    stream: Option<&StreamName>,
    opts: OpenOptions,
) -> SmbResult<Box<dyn Handle>> {
    let Some(stream) = stream else {
        return Ok(backend.open(path, opts).await?.0);
    };
    let (file, _) = backend.open(path, OpenOptions::default()).await?;
    let (handle, _) = backend.open_stream(file, path, stream, opts).await?;
    Ok(Box::new(StreamHandle(handle)))
}

fn set_mode(open: &mut Open, buffer: &[u8]) -> Result<(), u32> {
    let bytes = buffer
        .first_chunk()
        .ok_or(ntstatus::STATUS_INFO_LENGTH_MISMATCH)?;
    let mode = u32::from_le_bytes(*bytes);
    if mode & !SETTABLE_MODE != 0 {
        return Err(ntstatus::STATUS_INVALID_PARAMETER);
    }
    if open.handle.is_none() {
        return Err(ntstatus::STATUS_FILE_CLOSED);
    }
    let mutable = if open.create_options & FILE_NO_INTERMEDIATE_BUFFERING != 0 {
        FILE_SEQUENTIAL_ONLY
    } else {
        SETTABLE_MODE
    };
    open.create_options = (open.create_options & !mutable) | (mode & mutable);
    Ok(())
}

/// Returns the notification bits for the attributes and times the backend
/// changed and the result of restoring change time.
async fn set_basic_info(
    open: &mut Open,
    times: [i64; 4],
    attributes: u32,
) -> Result<(u32, SmbResult<()>), u32> {
    if times.iter().any(|&t| t < -2) {
        return Err(ntstatus::STATUS_INVALID_PARAMETER);
    }
    let handle = open.handle.as_ref().ok_or(ntstatus::STATUS_FILE_CLOSED)?;
    let file = open.file.as_ref().ok_or(ntstatus::STATUS_FILE_CLOSED)?;
    let _setting = file.time_lock().write().await;
    let current = handle.stat().await.map_err(|e| e.to_nt_status())?;
    // The attributes are the file's, also through an open of a named
    // stream of a directory.
    if (attributes & FILE_ATTRIBUTE_DIRECTORY != 0 && !current.is_directory)
        || (attributes & FILE_ATTRIBUTE_TEMPORARY != 0 && current.is_directory)
    {
        return Err(ntstatus::STATUS_INVALID_PARAMETER);
    }

    let mut passed = false;
    let wanted_attributes = attributes & VALID_SET_ATTRIBUTES;
    if attributes != 0 && wanted_attributes != current.attributes() & VALID_SET_ATTRIBUTES {
        handle
            .set_attributes(wanted_attributes)
            .await
            .map_err(|e| e.to_nt_status())?;
        passed = true;
    }

    let [creation, access, write, change] = times;
    let new_time = |t: i64, now: u64| u64::try_from(t).ok().filter(|&t| t != 0 && t != now);
    let wanted_times = FileTimes {
        creation_time: new_time(creation, current.creation_time),
        last_access_time: new_time(access, current.last_access_time),
        last_write_time: new_time(write, current.last_write_time),
        change_time: new_time(change, current.change_time),
    };
    if wanted_times != FileTimes::default() {
        handle
            .set_times(wanted_times)
            .await
            .map_err(|e| e.to_nt_status())?;
        passed = true;
    }
    // Zero keeps the open's policy. Both -1 and an explicit time suppress
    // updates until -2 releases that field.
    let fixed = |value, before| match value {
        0 => before,
        -2 => false,
        _ => true,
    };
    let fixed = FixedTimes {
        access: fixed(access, open.fixed_times.access),
        write: fixed(write, open.fixed_times.write),
        change: fixed(change, open.fixed_times.change),
    };
    open.fixed_times = fixed;
    // Setting an attribute or another time can advance change time.
    let restored = if passed && fixed.change && wanted_times.change_time.is_none() {
        handle
            .set_times(FileTimes {
                change_time: Some(current.change_time),
                ..FileTimes::default()
            })
            .await
    } else {
        Ok(())
    };
    // Only report fields the backend kept.
    let changed = if passed {
        handle
            .stat()
            .await
            .map_or(0, |after| changed_fields(&current, &after))
    } else {
        0
    };
    Ok((changed, restored))
}

/// The FILE_NOTIFY_CHANGE_* bits of the fields FileBasicInformation sets
/// that differ between `before` and `after`.
fn changed_fields(before: &FileInfo, after: &FileInfo) -> u32 {
    [
        (
            before.attributes() & VALID_SET_ATTRIBUTES != after.attributes() & VALID_SET_ATTRIBUTES,
            FILE_NOTIFY_CHANGE_ATTRIBUTES,
        ),
        (
            before.creation_time != after.creation_time,
            FILE_NOTIFY_CHANGE_CREATION,
        ),
        (
            before.last_access_time != after.last_access_time,
            FILE_NOTIFY_CHANGE_LAST_ACCESS,
        ),
        (
            before.last_write_time != after.last_write_time,
            FILE_NOTIFY_CHANGE_LAST_WRITE,
        ),
    ]
    .into_iter()
    .filter(|(differs, _)| *differs)
    .fold(0, |bits, (_, bit)| bits | bit)
}

/// FileFullEaInformation (MS-FSA 2.1.5.15.6): sets, replaces or, with an
/// empty value, removes each attribute `buffer` lists, all or none. On a
/// share without extended attributes a well-formed list fails with
/// STATUS_INVALID_DEVICE_REQUEST. A name listed twice takes the last value.
/// The attributes the file ends up with may take at most 65531 bytes as
/// [`ea::stored_length`] counts them; sets through different opens of the
/// file run one at a time, so together they stay within that. Extended
/// attributes belong to the file, so an open of a named stream sets none.
/// Leases stay as they are, and the close of the open reports the change.
async fn set_eas(share: &ShareBindings, open: &Open, buffer: &[u8]) -> Result<(), u32> {
    if open.on_stream {
        return Err(ntstatus::STATUS_INVALID_PARAMETER);
    }
    ea::check_full_list(buffer)?;
    if !share.extended_attributes {
        return Err(ntstatus::STATUS_INVALID_DEVICE_REQUEST);
    }
    let mut changes = ea::parse_full_list(buffer)?;
    ea::dedup(&mut changes);
    let handle = open.handle.as_ref().ok_or(ntstatus::STATUS_FILE_CLOSED)?;
    let file = open.file.as_ref().ok_or(ntstatus::STATUS_FILE_CLOSED)?;
    let _setting = file.lock_eas().await;
    let current = handle.eas().await.map_err(|e| e.to_nt_status())?;
    if ea::stored_length_after(&current, &changes) > ea::MAX_STORED_LENGTH {
        return Err(ntstatus::STATUS_EA_TOO_LARGE);
    }
    FixedTimes {
        change: open.fixed_times.change,
        ..FixedTimes::default()
    }
    .preserve(file, handle.as_ref(), async {
        handle.set_eas(&changes).await?;
        file.count_ea_change();
        open.eas_changed.store(true, Ordering::Release);
        Ok(())
    })
    .await
    .map_err(|e| e.to_nt_status())
}

/// FileEndOfFileInformation, or FileAllocationInformation when
/// `allocation` is set (MS-FSA 2.1.5.15.1, 2.1.5.15.4). An allocation size
/// below the end of file truncates the file to it; a larger one leaves the
/// file as it is, and no space is reserved.
async fn truncate(
    share: &ShareBindings,
    open_arc: &RwLock<Open>,
    size: u64,
    allocation: bool,
) -> Result<(), u32> {
    let measure = !share.watches.is_empty();
    let open = open_arc.read().await;
    if open.is_directory {
        return Err(ntstatus::STATUS_INVALID_PARAMETER);
    }
    let handle = open.handle.as_deref().ok_or(ntstatus::STATUS_FILE_CLOSED)?;
    let file = open.file.as_ref().ok_or(ntstatus::STATUS_FILE_CLOSED)?;
    // MS-FSA 2.1.5.15.1, 2.1.5.15.5: the leases on the file, all but the
    // one this open holds, break even when the size stays. They break again
    // once the size has changed, so a lease granted meanwhile does not keep
    // the old contents cached.
    let setting = file.time_lock().write().await;
    file.break_leases(Trigger::Write);
    let before = if allocation || measure {
        let info = handle.stat().await.map_err(|e| e.to_nt_status())?;
        if allocation && size >= info.end_of_file {
            return Ok(());
        }
        info.end_of_file
    } else {
        0
    };
    let result = open
        .fixed_times
        .preserve_locked(handle, handle.truncate(size))
        .await;
    file.break_leases(Trigger::Write);
    let ((), restored) = result.map_err(|e| e.to_nt_status())?;
    // The close of an open whose stream it resized reports the stream.
    if open.on_stream {
        open.resized.store(true, Ordering::Release);
    }
    let resized = measure
        && handle
            .stat()
            .await
            .map_or(true, |after| after.end_of_file != before);
    drop(setting);
    drop(open);
    report_resized(share, open_arc, resized).await;
    restored.map_err(|e| e.to_nt_status())
}

/// Any open on the same link or named stream can clear its disposition.
async fn set_disposition(share: &ShareBindings, open: &Open, delete: bool) -> Result<(), u32> {
    let file = open.file.as_ref().ok_or(ntstatus::STATUS_FILE_CLOSED)?;
    if delete {
        let handle = open.handle.as_ref().ok_or(ntstatus::STATUS_FILE_CLOSED)?;
        let info = handle.stat().await.map_err(|e| e.to_nt_status())?;
        if info.read_only {
            return Err(ntstatus::STATUS_CANNOT_DELETE);
        }
        if open.is_directory
            && !open
                .fixed_times
                .for_read()
                .preserve(file, handle.as_ref(), handle.dir_is_empty())
                .await
                .map_err(|e| e.to_nt_status())?
        {
            return Err(ntstatus::STATUS_DIRECTORY_NOT_EMPTY);
        }
        if !open.on_stream {
            let path = file.path();
            let mut check = share.backend.can_delete(&path).await;
            if matches!(check, Err(SmbError::NotFound | SmbError::PathNotFound)) {
                let now = file.path();
                if now != path {
                    check = share.backend.can_delete(&now).await;
                }
            }
            match check {
                Ok(()) | Err(SmbError::NotFound | SmbError::PathNotFound) => {}
                Err(e) => return Err(e.to_nt_status()),
            }
        }
    }
    file.set_delete_pending(delete);
    if delete && open.is_directory {
        open.marked_deleted.store(true, Ordering::Release);
    }
    Ok(())
}

/// Ends every watch of the directory `open` just marked for deletion,
/// whichever open armed it and under whichever of the directory's names,
/// with STATUS_DELETE_PENDING (MS-FSA 2.1.5.15.3). The caller holds the
/// share's names lock.
fn end_watches_of_deleted(share: &ShareBindings, open: &Open) {
    if let Some(file) = &open.file {
        file.with_file_index(|index| {
            for path in file.open_paths() {
                share.watches.end_at(&path, index);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use tokio::sync::{Notify, RwLock, Semaphore};

    use super::*;
    use crate::backend::{
        BackendCapabilities, Handle, OpenAction, OpenIntent, OpenOptions, ShareBackend,
    };
    use crate::builder::Access;
    use crate::conn::state::{Session, TreeConnect};
    use crate::error::SmbResult;
    use crate::files::{FileRef, Sharing};
    use crate::proto::auth::ntlm::Identity;
    use crate::proto::header::{Command, HeaderTail};
    use crate::proto::messages::FileId;
    use crate::tests::memfs::MemFsBackend;
    use crate::{Share, SmbServer};

    /// Memory backend that counts renames and, once the first has run in
    /// the backend, tells `waiting` and waits for a permit from `go` before
    /// returning it.
    struct HoldRename {
        inner: MemFsBackend,
        renames: Arc<AtomicUsize>,
        waiting: Arc<Notify>,
        go: Arc<Semaphore>,
    }

    #[async_trait]
    impl ShareBackend for HoldRename {
        async fn open(
            &self,
            path: &SmbPath,
            opts: OpenOptions,
        ) -> SmbResult<(Box<dyn Handle>, OpenAction)> {
            self.open_with_mode(path, opts, false).await
        }

        #[doc(hidden)]
        async fn open_with_mode(
            &self,
            path: &SmbPath,
            opts: OpenOptions,
            metadata_only: bool,
        ) -> SmbResult<(Box<dyn Handle>, OpenAction)> {
            self.inner.open_with_mode(path, opts, metadata_only).await
        }

        async fn can_delete(&self, path: &SmbPath) -> SmbResult<()> {
            self.inner.can_delete(path).await
        }

        async fn unlink(&self, path: &SmbPath) -> SmbResult<()> {
            self.inner.unlink(path).await
        }

        async fn rename(&self, from: &SmbPath, to: &SmbPath, replace: bool) -> SmbResult<()> {
            let result = self.inner.rename(from, to, replace).await;
            if self.renames.fetch_add(1, Ordering::SeqCst) == 0 {
                self.waiting.notify_one();
                self.go.acquire().await.expect("gate").forget();
            }
            result
        }

        #[doc(hidden)]
        async fn rename_open_entry(
            &self,
            from: &SmbPath,
            to: &SmbPath,
            replace: bool,
            expected_source_index: u64,
        ) -> SmbResult<crate::RenameOutcome> {
            let result = self
                .inner
                .rename_open_entry(from, to, replace, expected_source_index)
                .await;
            if self.renames.fetch_add(1, Ordering::SeqCst) == 0 {
                self.waiting.notify_one();
                self.go.acquire().await.expect("gate").forget();
            }
            result
        }

        fn capabilities(&self) -> BackendCapabilities {
            self.inner.capabilities()
        }
    }

    fn rename_body(file_id: FileId, to: &str) -> Vec<u8> {
        let name: Vec<u8> = to.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut buffer = vec![1];
        buffer.resize(16, 0);
        buffer.extend_from_slice(&(name.len() as u32).to_le_bytes());
        buffer.extend_from_slice(&name);
        let req = SetInfoRequest {
            structure_size: 33,
            info_type: 1,
            file_information_class: ic::FILE_RENAME_INFORMATION,
            buffer_length: buffer.len() as u32,
            buffer_offset: 0x60,
            reserved: 0,
            additional_information: 0,
            file_id,
            buffer,
        };
        let mut body = Vec::new();
        req.write_to(&mut body)
            .expect("encoding into a Vec cannot fail");
        body
    }

    #[tokio::test]
    async fn renames_on_a_share_run_one_at_a_time() {
        let renames = Arc::new(AtomicUsize::new(0));
        let waiting = Arc::new(Notify::new());
        let go = Arc::new(Semaphore::new(0));
        let backend = HoldRename {
            inner: MemFsBackend::new()
                .with_file("d\\f", b"x")
                .with_file("h", b"y"),
            renames: Arc::clone(&renames),
            waiting: Arc::clone(&waiting),
            go: Arc::clone(&go),
        };
        let server = SmbServer::builder()
            .listen("127.0.0.1:0".parse().unwrap())
            .share(Share::new("s", backend).public())
            .build()
            .unwrap();
        let state = server.state();
        let share = state.find_share("s").await.unwrap();
        let conn = Arc::new(Connection::new(
            state.config.server_guid,
            state.config.max_read_size,
            state.config.max_write_size,
        ));
        let session = Session::new(Identity::Anonymous, [0; 16], [0; 16], false, None);
        let tree = TreeConnect::new(1, Arc::clone(&share), Access::ReadWrite);
        let mut file_ids = Vec::new();
        for (path, directory) in [("d\\f", false), ("h", false)] {
            let path: SmbPath = path.parse().unwrap();
            let opts = OpenOptions {
                directory,
                intent: OpenIntent::OpenOrCreate,
                ..OpenOptions::default()
            };
            let (handle, _) = share.backend.open(&path, opts).await.unwrap();
            let info = handle.stat().await.unwrap();
            let sharing = Sharing {
                access: DELETE,
                share: 7,
            };
            let file = FileRef::register(&share, &info, &path, sharing.into())
                .unwrap()
                .0;
            let file_id = tree.alloc_file_id();
            let open = Open {
                file_id,
                handle: Some(handle),
                granted_access: DELETE,
                is_directory: directory,
                on_stream: false,
                delete_on_close: false,
                search_state: None,
                fixed_times: Default::default(),
                create_options: 0,
                file: Some(file),
                slot: None,
                durable: None,
                watch: None,
                wrote: Default::default(),
                created: false,
                marked_deleted: Default::default(),
                ea_cursor: Default::default(),
                eas_changed: Default::default(),
                resized: Default::default(),
                moved_data: false,
            };
            tree.opens
                .write()
                .await
                .insert(file_id, Arc::new(RwLock::new(open)));
            file_ids.push(file_id);
        }
        session
            .trees
            .write()
            .await
            .insert(1, Arc::new(RwLock::new(tree)));
        conn.sessions
            .write()
            .await
            .insert(1, Arc::new(RwLock::new(session)));

        let hdr = Smb2Header {
            command: Command::SetInfo,
            tail: HeaderTail::sync(1),
            session_id: 1,
            ..Smb2Header::default()
        };
        let rename = |file_id, to: &str| {
            let state = Arc::clone(&state);
            let conn = Arc::clone(&conn);
            let body = rename_body(file_id, to);
            tokio::spawn(async move {
                match handle(&state, &conn, &hdr, &body, 0).await {
                    Outcome::Done(response) => response.status,
                    Outcome::Pending(_) => panic!("the rename waits"),
                }
            })
        };
        let file = rename(file_ids[0], "d\\g");
        waiting.notified().await;
        let other = rename(file_ids[1], "i");
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            renames.load(Ordering::SeqCst),
            1,
            "a rename ran during another"
        );

        go.add_permits(1);
        assert_eq!(file.await.unwrap(), ntstatus::STATUS_SUCCESS);
        assert_eq!(other.await.unwrap(), ntstatus::STATUS_SUCCESS);
        assert_eq!(renames.load(Ordering::SeqCst), 2);
        assert!(share.files.path_is_open(&"d\\g".parse().unwrap(), false));
        assert!(share.files.path_is_open(&"i".parse().unwrap(), false));
    }

    fn p(s: &str) -> SmbPath {
        s.parse().unwrap()
    }

    /// (action, path) of each change renaming `from` to `to` reports.
    fn changes(
        from: &str,
        to: &str,
        is_directory: bool,
        replaced: Option<(&str, bool)>,
    ) -> Vec<(u32, String, u32)> {
        let replaced = replaced.map(|(name, is_directory)| StoredEntry {
            name: name.to_string(),
            is_directory,
            file_index: 0,
        });
        rename_changes(&p(from), &p(to), is_directory, replaced, false, false)
            .into_iter()
            .map(|(path, action, filter, _)| (action, path.display_backslash(), filter))
            .collect()
    }

    #[test]
    fn a_backend_sees_neither_a_replaced_entry_go_nor_a_link_renamed_over_another() {
        let stored = || {
            Some(StoredEntry {
                name: "b".to_string(),
                is_directory: false,
                file_index: 7,
            })
        };
        let seen = |links| {
            rename_changes(&p("a"), &p("b"), false, stored(), links, false)
                .into_iter()
                .map(|(path, action, _, seen)| (action, path.display_backslash(), seen))
                .collect::<Vec<_>>()
        };
        let s = |x: &str| x.to_string();
        assert_eq!(
            seen(false),
            [
                (FILE_ACTION_REMOVED, s("b"), false),
                (FILE_ACTION_RENAMED_OLD_NAME, s("a"), true),
                (FILE_ACTION_RENAMED_NEW_NAME, s("b"), true),
            ]
        );
        assert_eq!(
            seen(true),
            [
                (FILE_ACTION_REMOVED, s("b"), false),
                (FILE_ACTION_RENAMED_OLD_NAME, s("a"), true),
                (FILE_ACTION_RENAMED_NEW_NAME, s("b"), false),
            ]
        );
    }

    const FILE: u32 = FILE_NOTIFY_CHANGE_FILE_NAME;
    const DIR: u32 = FILE_NOTIFY_CHANGE_DIR_NAME;
    const LAST_WRITE: u32 = FILE_NOTIFY_CHANGE_LAST_WRITE;

    #[test]
    fn renames_report_by_directory_and_kind() {
        let s = |x: &str| x.to_string();
        assert_eq!(
            changes("d\\a", "D\\b", false, None),
            [
                (FILE_ACTION_RENAMED_OLD_NAME, s("d\\a"), FILE),
                (FILE_ACTION_RENAMED_NEW_NAME, s("D\\b"), FILE),
                (FILE_ACTION_MODIFIED, s("D"), LAST_WRITE),
            ]
        );
        assert_eq!(
            changes("d\\a", "e\\a", true, None),
            [
                (FILE_ACTION_REMOVED, s("d\\a"), DIR),
                (FILE_ACTION_ADDED, s("e\\a"), DIR),
                (FILE_ACTION_MODIFIED, s("e"), LAST_WRITE),
            ]
        );
        // A change of case only is a rename within the directory.
        assert_eq!(
            changes("d\\a", "d\\A", false, None),
            [
                (FILE_ACTION_RENAMED_OLD_NAME, s("d\\a"), FILE),
                (FILE_ACTION_RENAMED_NEW_NAME, s("d\\A"), FILE),
                (FILE_ACTION_MODIFIED, s("d"), LAST_WRITE),
            ]
        );
        // The same name in the same directory, however the directory is
        // spelled, reports nothing.
        assert!(changes("d\\a", "d\\a", false, None).is_empty());
        assert!(changes("d\\a", "D\\a", false, None).is_empty());
    }

    #[test]
    fn a_rename_into_the_share_root_modifies_no_directory() {
        let s = |x: &str| x.to_string();
        assert_eq!(
            changes("d\\a", "a", false, None),
            [
                (FILE_ACTION_REMOVED, s("d\\a"), FILE),
                (FILE_ACTION_ADDED, s("a"), FILE),
            ]
        );
    }

    #[test]
    fn an_entry_at_the_new_name_is_removed_first_under_its_stored_name() {
        let s = |x: &str| x.to_string();
        let stored = Some(("t", false));
        assert_eq!(
            changes("d\\a", "d\\t", false, stored),
            [
                (FILE_ACTION_REMOVED, s("d\\t"), FILE),
                (FILE_ACTION_RENAMED_OLD_NAME, s("d\\a"), FILE),
                (FILE_ACTION_RENAMED_NEW_NAME, s("d\\t"), FILE),
                (FILE_ACTION_MODIFIED, s("d"), LAST_WRITE),
            ]
        );
        assert_eq!(
            changes("d\\a", "d\\T", false, stored),
            [
                (FILE_ACTION_REMOVED, s("d\\t"), FILE),
                (FILE_ACTION_RENAMED_OLD_NAME, s("d\\a"), FILE),
                (FILE_ACTION_RENAMED_NEW_NAME, s("d\\T"), FILE),
                (FILE_ACTION_MODIFIED, s("d"), LAST_WRITE),
            ]
        );
        assert_eq!(
            changes("d\\a", "e\\t", true, stored),
            [
                (FILE_ACTION_REMOVED, s("e\\t"), FILE),
                (FILE_ACTION_REMOVED, s("d\\a"), DIR),
                (FILE_ACTION_ADDED, s("e\\t"), DIR),
                (FILE_ACTION_MODIFIED, s("e"), LAST_WRITE),
            ]
        );
        // An open spelled differently from the stored name renamed to it.
        assert!(changes("d\\X", "d\\x", false, Some(("x", false))).is_empty());
        // A change of case finds the renamed file itself.
        assert_eq!(
            changes("d\\x", "d\\X", false, Some(("x", false))),
            [
                (FILE_ACTION_REMOVED, s("d\\x"), FILE),
                (FILE_ACTION_RENAMED_OLD_NAME, s("d\\x"), FILE),
                (FILE_ACTION_RENAMED_NEW_NAME, s("d\\X"), FILE),
                (FILE_ACTION_MODIFIED, s("d"), LAST_WRITE),
            ]
        );
    }
}
