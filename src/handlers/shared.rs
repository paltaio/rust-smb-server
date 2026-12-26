//! Internal helpers shared across handlers: tree/open lookup, etc.

use std::sync::Arc;

use crate::proto::header::Smb2Header;
use crate::proto::messages::{Dialect, FileId};
use tokio::sync::RwLock;

use crate::backend::{FileTimes, Handle};
use crate::conn::pending::Stop;
use crate::conn::state::{Connection, FixedTimes, Open, Session, TreeConnect};
use crate::error::SmbResult;
use crate::files::{FileRef, close_open};
use crate::handlers::pipes;
use crate::ntstatus;

/// Look up the session and tree referenced by `hdr`, returning the tree
/// inside the session. Returns the appropriate NTSTATUS on miss.
pub async fn lookup_session_tree(
    conn: &Arc<Connection>,
    hdr: &Smb2Header,
) -> Result<Arc<RwLock<TreeConnect>>, u32> {
    let tid = hdr.tree_id().ok_or(ntstatus::STATUS_INVALID_PARAMETER)?;
    lookup_tree(conn, hdr.session_id, tid).await
}

/// The tree `tid` of the session `sid`, or the status of a request on it
/// when either is gone.
pub async fn lookup_tree(
    conn: &Arc<Connection>,
    sid: u64,
    tid: u32,
) -> Result<Arc<RwLock<TreeConnect>>, u32> {
    let sess_arc = lookup_session(conn, sid).await?;
    let sess = sess_arc.read().await;
    let trees = sess.trees.read().await;
    trees
        .get(&tid)
        .cloned()
        .ok_or(ntstatus::STATUS_NETWORK_NAME_DELETED)
}

pub async fn lookup_session(conn: &Arc<Connection>, sid: u64) -> Result<Arc<RwLock<Session>>, u32> {
    if sid == 0 {
        return Err(ntstatus::STATUS_USER_SESSION_DELETED);
    }
    let sessions = conn.sessions.read().await;
    sessions
        .get(&sid)
        .cloned()
        .ok_or(ntstatus::STATUS_USER_SESSION_DELETED)
}

pub async fn lookup_open(
    tree: &Arc<RwLock<TreeConnect>>,
    file_id: FileId,
) -> Option<Arc<RwLock<Open>>> {
    let tree = tree.read().await;
    let opens = tree.opens.read().await;
    opens.get(&file_id).cloned()
}

/// Closes the open or pipe `file_id` of `tree`, as a CLOSE does, without a
/// response.
pub async fn discard_open(conn: &Connection, tree: &Arc<RwLock<TreeConnect>>, file_id: FileId) {
    let tree = tree.read().await;
    let removed = tree.opens.write().await.remove(&file_id);
    if let Some(open) = removed {
        drop(tree);
        conn.pending
            .stop_where(Stop::Retry, |op| op.file_id == Some(file_id));
        close_open(&open, false).await;
    } else {
        pipes(&tree).remove(&file_id);
    }
}

/// True if a READ or WRITE on `dialect` may carry `channel`. Every
/// connection is TCP, so on SMB 3.x an RDMA channel is never valid; on
/// earlier dialects the field is reserved and ignored.
pub fn channel_is_valid(dialect: Option<Dialect>, channel: u32) -> bool {
    channel == 0
        || !matches!(
            dialect,
            Some(Dialect::Smb300 | Dialect::Smb302 | Dialect::Smb311)
        )
}

impl FixedTimes {
    pub(crate) fn for_read(self) -> Self {
        Self {
            access: self.access,
            write: false,
            change: self.access && self.change,
        }
    }

    pub(super) async fn snapshot(self, handle: &dyn Handle) -> SmbResult<FileTimes> {
        if self == Self::default() {
            return Ok(FileTimes::default());
        }
        let info = handle.stat().await?;
        Ok(FileTimes {
            last_access_time: self.access.then_some(info.last_access_time),
            last_write_time: self.write.then_some(info.last_write_time),
            change_time: self.change.then_some(info.change_time),
            creation_time: None,
        })
    }

    pub(crate) async fn preserve<T>(
        self,
        file: &FileRef,
        handle: &dyn Handle,
        operation: impl Future<Output = SmbResult<T>>,
    ) -> SmbResult<T> {
        if self == Self::default() {
            let _shared = file.time_lock().read().await;
            return operation.await;
        }
        let _exclusive = file.time_lock().write().await;
        let (value, restored) = self.preserve_locked(handle, operation).await?;
        restored?;
        Ok(value)
    }

    pub(super) async fn preserve_io<T>(
        self,
        file: &FileRef,
        handle: &dyn Handle,
        check: impl FnOnce() -> Result<(), u32>,
        operation: impl Future<Output = SmbResult<T>>,
    ) -> Result<T, u32> {
        if self == Self::default() {
            let _shared = file.time_lock().read().await;
            check()?;
            return operation.await.map_err(|e| e.to_nt_status());
        }
        let _exclusive = file.time_lock().write().await;
        let saved = self.snapshot(handle).await.map_err(|e| e.to_nt_status())?;
        // A range lock can arrive while waiting for the guard or the stat.
        check()?;
        let (value, restored) = Self::run_and_restore(handle, saved, operation)
            .await
            .map_err(|e| e.to_nt_status())?;
        restored.map_err(|e| e.to_nt_status())?;
        Ok(value)
    }

    /// The caller holds the file's exclusive timestamp lock. A successful
    /// change must be recorded even if restoring its timestamps failed.
    pub(super) async fn preserve_locked<T>(
        self,
        handle: &dyn Handle,
        operation: impl Future<Output = SmbResult<T>>,
    ) -> SmbResult<(T, SmbResult<()>)> {
        let saved = self.snapshot(handle).await?;
        Self::run_and_restore(handle, saved, operation).await
    }

    async fn run_and_restore<T>(
        handle: &dyn Handle,
        saved: FileTimes,
        operation: impl Future<Output = SmbResult<T>>,
    ) -> SmbResult<(T, SmbResult<()>)> {
        let result = operation.await;
        // Even a failed operation may have transferred data.
        let restored = if saved == FileTimes::default() {
            Ok(())
        } else {
            handle.set_times(saved).await
        };
        Ok((result?, restored))
    }
}
