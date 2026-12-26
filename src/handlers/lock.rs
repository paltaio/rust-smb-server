//! A single blocking lock waits for conflicting ranges and write-lease
//! breaks. Fail-immediately and multi-range locks return
//! STATUS_LOCK_NOT_GRANTED on either conflict.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use tokio::time::Instant;

use crate::conn::pending::{Stop, stopped};
use crate::conn::state::Connection;
use crate::dispatch::HandlerResponse;
use crate::files::{FileRef, LockWait, MAX_BREAK_WAIT};
use crate::handlers::{Outcome, Pending};
use crate::ntstatus;
use crate::proto::header::Smb2Header;
use crate::proto::messages::{FileId, LockElement, LockRequest, LockResponse};
use crate::server::ServerState;

const SHARED: u32 = LockElement::FLAG_SHARED_LOCK;
const EXCLUSIVE: u32 = LockElement::FLAG_EXCLUSIVE_LOCK;
const UNLOCK: u32 = LockElement::FLAG_UNLOCK;
const FAIL_IMMEDIATELY: u32 = LockElement::FLAG_FAIL_IMMEDIATELY;

pub(crate) async fn handle(
    server: &Arc<ServerState>,
    conn: &Arc<Connection>,
    hdr: &Smb2Header,
    body: &[u8],
    retained: usize,
) -> Outcome {
    let Ok(req) = LockRequest::parse(body) else {
        return Outcome::Done(HandlerResponse::err(ntstatus::STATUS_INVALID_PARAMETER));
    };
    let result = with_file(conn, hdr, req.file_id, |file| {
        let limit = server.max_locks_per_open.load(Ordering::Relaxed);
        if let [lock] = req.locks.as_slice()
            && matches!(lock.flags, SHARED | EXCLUSIVE)
        {
            if let Some(wait) = file.lock_range_or_wait(
                lock.offset,
                lock.length,
                lock.flags == EXCLUSIVE,
                limit,
                || Ok(()),
            )? {
                return suspend(server, conn, hdr, req.file_id, lock.clone(), wait, retained);
            }
        } else {
            immediate(file, &req.locks, limit)?;
        }
        Ok(Outcome::Done(success()))
    })
    .await;
    result.unwrap_or_else(|status| Outcome::Done(HandlerResponse::err(status)))
}

// Keep the session, tree and open in their tables until the lock is
// granted or the waiter registered. Teardown removes entries under the
// corresponding write guards.
async fn with_file<T>(
    conn: &Connection,
    hdr: &Smb2Header,
    id: FileId,
    apply: impl FnOnce(&FileRef) -> Result<T, u32>,
) -> Result<T, u32> {
    let tid = hdr.tree_id().ok_or(ntstatus::STATUS_INVALID_PARAMETER)?;
    loop {
        let busy = {
            let sessions = conn.sessions.read().await;
            let session = sessions
                .get(&hdr.session_id)
                .ok_or(ntstatus::STATUS_USER_SESSION_DELETED)?
                .read()
                .await;
            let trees = session.trees.read().await;
            let tree = trees
                .get(&tid)
                .ok_or(ntstatus::STATUS_NETWORK_NAME_DELETED)?
                .read()
                .await;
            let opens = tree.opens.read().await;
            let open = opens.get(&id).ok_or(ntstatus::STATUS_FILE_CLOSED)?;
            if conn.is_closing() {
                return Err(ntstatus::STATUS_CANCELLED);
            }
            if let Ok(open) = open.try_read() {
                if open.is_directory {
                    return Err(ntstatus::STATUS_INVALID_PARAMETER);
                }
                return apply(open.file.as_ref().ok_or(ntstatus::STATUS_FILE_CLOSED)?);
            }
            Arc::clone(open)
        };
        // SET_INFO can hold the open across backend I/O. Let teardown
        // detach it while we wait, then check the tables again in order.
        drop(busy.read().await);
    }
}

fn immediate(file: &FileRef, locks: &[LockElement], limit: usize) -> Result<(), u32> {
    let first = locks.first().ok_or(ntstatus::STATUS_INVALID_PARAMETER)?;
    if first.flags & UNLOCK != 0 {
        // Unlocks done before a failure stay done.
        return locks.iter().try_for_each(|l| {
            if l.flags & !FAIL_IMMEDIATELY != UNLOCK {
                return Err(ntstatus::STATUS_INVALID_PARAMETER);
            }
            file.unlock_range(l.offset, l.length)
        });
    }
    if !locks.iter().all(|l| {
        matches!(l.flags & !FAIL_IMMEDIATELY, SHARED | EXCLUSIVE) && l.flags & FAIL_IMMEDIATELY != 0
    }) {
        return Err(ntstatus::STATUS_INVALID_PARAMETER);
    }
    for (i, l) in locks.iter().enumerate() {
        if let Err(status) = file.lock_range(l.offset, l.length, l.flags & EXCLUSIVE != 0, limit) {
            for t in &locks[..i] {
                file.undo_lock(t.offset, t.length, t.flags & EXCLUSIVE != 0);
            }
            return Err(status);
        }
    }
    Ok(())
}

fn suspend(
    server: &Arc<ServerState>,
    conn: &Arc<Connection>,
    hdr: &Smb2Header,
    id: FileId,
    lock: LockElement,
    mut wait: LockWait,
    retained: usize,
) -> Result<Outcome, u32> {
    let (op, mut stop) = conn
        .pending
        .reserve(hdr, Some(id), retained)
        .ok_or(ntstatus::STATUS_INSUFFICIENT_RESOURCES)?;
    let (conn, server, hdr) = (Arc::clone(conn), Arc::clone(server), *hdr);
    let async_id = op.async_id;
    let work = async move {
        let retry = async {
            let mut lease_deadline = None;
            loop {
                let timed_out = match &mut wait {
                    LockWait::Range(rx) => {
                        lease_deadline = None;
                        if rx.changed().await.is_err() {
                            return Err(ntstatus::STATUS_FILE_CLOSED);
                        }
                        false
                    }
                    LockWait::Lease(brk) => {
                        let deadline =
                            *lease_deadline.get_or_insert_with(|| Instant::now() + MAX_BREAK_WAIT);
                        tokio::select! {
                            biased;
                            () = tokio::time::sleep_until(deadline) => true,
                            changed = brk.changed() => !changed,
                        }
                    }
                };
                #[cfg(test)]
                if let Some(pause) = conn.pending.before_lock_retry.lock().unwrap().take() {
                    pause();
                }
                let result = with_file(&conn, &hdr, id, |file| {
                    let limit = server.max_locks_per_open.load(Ordering::Relaxed);
                    file.lock_range_or_wait(
                        lock.offset,
                        lock.length,
                        lock.flags == EXCLUSIVE,
                        limit,
                        || conn.pending.claim_lock(async_id).map_err(stop_status),
                    )
                })
                .await;
                match result {
                    Ok(Some(LockWait::Lease(_))) if timed_out => {
                        return Err(ntstatus::STATUS_LOCK_NOT_GRANTED);
                    }
                    Ok(Some(next)) => wait = next,
                    Ok(None) => return Ok(()),
                    Err(status) => return Err(status),
                }
            }
        };
        let result = tokio::select! {
            biased;
            why = stopped(&mut stop) => Err(stop_status(why)),
            result = retry => match result {
                // CLOSE detaches the open before it queues its reply.
                // Wait for that reply or a CANCEL even if the node is gone.
                Err(
                    ntstatus::STATUS_FILE_CLOSED
                    | ntstatus::STATUS_NETWORK_NAME_DELETED
                    | ntstatus::STATUS_USER_SESSION_DELETED,
                ) => Err(stop_status(stopped(&mut stop).await)),
                result => result,
            },
        };
        match result {
            Ok(()) => success(),
            Err(status) => {
                // A CANCEL can arrive during the last poll of the retry.
                // Removal under the pending mutex freezes the stop reason.
                conn.pending.finish(async_id);
                HandlerResponse::err(stop.borrow().map_or(status, stop_status))
            }
        }
    };
    Ok(Outcome::Pending(Pending {
        op,
        work: Box::pin(work),
    }))
}

fn stop_status(why: Stop) -> u32 {
    match why {
        Stop::Cancelled => ntstatus::STATUS_CANCELLED,
        Stop::Retry => ntstatus::STATUS_RANGE_NOT_LOCKED,
    }
}

fn success() -> HandlerResponse {
    let mut buf = Vec::new();
    LockResponse::default().write_to(&mut buf).expect("encode");
    HandlerResponse::ok(buf)
}
