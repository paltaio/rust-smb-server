//! WRITE handler.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::proto::header::Smb2Header;
use crate::proto::messages::write::WriteRequestRef;
use crate::proto::messages::{Dialect, WriteRequest, WriteResponse};

use crate::access_mask::{FILE_APPEND_DATA, FILE_WRITE_DATA};
use crate::conn::state::Connection;
use crate::dispatch::HandlerResponse;
use crate::error::SmbError;
use crate::files::Trigger;
use crate::handlers::create::{FILE_NO_INTERMEDIATE_BUFFERING, WRITE_THROUGH_OPTIONS};
use crate::handlers::shared::{channel_is_valid, lookup_open, lookup_session_tree};
use crate::ntstatus;
use crate::server::ServerState;

/// Largest DataOffset of a WRITE that carries its data inline (MS-SMB2
/// 3.3.5.13).
const MAX_DATA_OFFSET: u16 = 0x100;

pub async fn handle(
    _server: &Arc<ServerState>,
    conn: &Arc<Connection>,
    hdr: &Smb2Header,
    body: &[u8],
) -> HandlerResponse {
    let Some(req) = WriteRequestRef::parse(body) else {
        return HandlerResponse::err(ntstatus::STATUS_INVALID_PARAMETER);
    };
    let max_write = *conn.max_write_size.read().await;
    if req.length > max_write {
        return HandlerResponse::err(ntstatus::STATUS_INVALID_PARAMETER);
    }
    let tree_arc = match lookup_session_tree(conn, hdr).await {
        Ok(t) => t,
        Err(s) => return HandlerResponse::err(s),
    };
    let open_arc = match lookup_open(&tree_arc, req.file_id).await {
        Some(o) => o,
        None => return HandlerResponse::err(ntstatus::STATUS_FILE_CLOSED),
    };
    let dialect = *conn.dialect.read().await;
    if !channel_is_valid(dialect, req.channel) {
        return HandlerResponse::err(ntstatus::STATUS_INVALID_PARAMETER);
    }
    if req.data_offset > MAX_DATA_OFFSET {
        return HandlerResponse::err(ntstatus::STATUS_INVALID_PARAMETER);
    }

    let open = open_arc.read().await;
    let (Some(file), Some(handle)) = (&open.file, open.handle.as_deref()) else {
        return HandlerResponse::err(ntstatus::STATUS_FILE_CLOSED);
    };

    // MS-SMB2 3.3.5.13: a per-request write-through needs an unbuffered
    // write. UNBUFFERED is defined from 3.0.2 on.
    let unbuffered_dialect = matches!(dialect, Some(Dialect::Smb302 | Dialect::Smb311));
    let write_through_flag = req.flags & WriteRequest::FLAG_WRITE_THROUGH != 0;
    let unbuffered_flag =
        unbuffered_dialect && req.flags & WriteRequest::FLAG_WRITE_UNBUFFERED != 0;
    let unbuffered_open = open.create_options & FILE_NO_INTERMEDIATE_BUFFERING != 0;
    let checks_write_through = !matches!(dialect, None | Some(Dialect::Smb202));
    if checks_write_through && write_through_flag && !unbuffered_flag && !unbuffered_open {
        return HandlerResponse::err(ntstatus::STATUS_INVALID_PARAMETER);
    }
    let write_through = (checks_write_through && write_through_flag)
        || unbuffered_flag
        || open.create_options & WRITE_THROUGH_OPTIONS != 0;

    // MS-SMB2 3.3.5.13 and its note <365>: FILE_WRITE_DATA or
    // FILE_APPEND_DATA alone lets a WRITE overwrite and grow the file.
    if open.granted_access & (FILE_WRITE_DATA | FILE_APPEND_DATA) == 0 {
        return HandlerResponse::err(ntstatus::STATUS_ACCESS_DENIED);
    }

    if req.length == 0 {
        let mut buf = Vec::new();
        WriteResponse::new(0)
            .write_to(&mut buf)
            .expect("encoding into a Vec cannot fail");
        return HandlerResponse::ok(buf);
    }

    let result = open
        .fixed_times
        .preserve_io(
            file,
            handle,
            || file.check_io(req.offset, u64::from(req.length), true),
            async {
                file.break_leases(Trigger::Write);
                let result = handle.write(req.offset, req.data).await;
                if !result
                    .as_ref()
                    .is_err_and(SmbError::leaves_target_unchanged)
                {
                    open.wrote.store(true, Ordering::Release);
                }
                // Catch leases granted while the data was being written.
                file.break_leases(Trigger::Write);
                result
            },
        )
        .await;
    let count = match result {
        Ok(n) => n,
        Err(status) => return HandlerResponse::err(status),
    };
    if write_through && let Err(e) = handle.flush().await {
        return HandlerResponse::err(e.to_nt_status());
    }
    drop(open);
    let mut buf = Vec::new();
    WriteResponse::new(count)
        .write_to(&mut buf)
        .expect("encode");
    HandlerResponse::ok(buf)
}
