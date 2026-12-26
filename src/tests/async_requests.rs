//! Requests answered asynchronously while a lease break completes, driven
//! through the dispatcher with time paused where the acknowledgment timer
//! matters.

use std::sync::Arc;
use std::time::Duration;

use crate::ShareBackend;
use crate::access_mask::FILE_WRITE_ATTRIBUTES;
use crate::dispatch::dispatch_frame;
use crate::files::LEASE_BREAK_TIMEOUT;
use crate::ntstatus;
use crate::proto::crypto::{SigningAlgo, verify};
use crate::proto::header::{Command, SMB2_FLAGS_ASYNC_COMMAND, SMB2_FLAGS_SIGNED, SMB2_HEADER_LEN};
use crate::proto::messages::{
    CloseRequest, CreateContext, CreateRequest, CreateResponse, FileId, LeaseBreakAck,
    LeaseBreakNotification, LeaseContext, LockElement, LockRequest, SetInfoRequest, WriteRequest,
};
use crate::server::ServerState;
use crate::tests::gated::{Gated, Op};
use crate::tests::memfs::MemFsBackend;
use crate::tests::peer::{KEY, Peer, START_CREDITS, header, status};
use crate::{Share, SmbServer};

const LEASE_KEY: [u8; 16] = [0xA1; 16];
const READ_WRITE: u32 = 0x3;
const DELETE: u32 = 0x0001_0000;
const READ_ATTRIBUTES: u32 = 0x80;
const SHARE_READ_WRITE: u32 = 0x3;
const RH: u32 = 0x3;

fn create_body(access: u32, share: u32, lease: bool) -> Vec<u8> {
    create_body_with(access, share, lease.then_some(RH))
}

/// A CREATE of f.txt asking for the lease state `lease` under
/// `LEASE_KEY`.
fn create_body_with(access: u32, share: u32, lease: Option<u32>) -> Vec<u8> {
    let name = crate::utils::utf16le("f.txt");
    let mut contexts = Vec::new();
    if let Some(state) = lease {
        let data = LeaseContext {
            key: LEASE_KEY,
            state,
            ..LeaseContext::default()
        }
        .encode();
        CreateContext::encode_chain(
            &[CreateContext {
                name: CreateContext::NAME_RQLS.to_vec(),
                data,
            }],
            &mut contexts,
        )
        .expect("contexts");
    }
    let name_padded = {
        let mut n = name.clone();
        n.resize(n.len().next_multiple_of(8), 0);
        n
    };
    let mut body = Vec::new();
    CreateRequest {
        structure_size: 57,
        security_flags: 0,
        requested_oplock_level: if lease.is_some() { 0xFF } else { 0 },
        impersonation_level: 2,
        smb_create_flags: 0,
        reserved: 0,
        desired_access: access,
        file_attributes: 0,
        share_access: share,
        create_disposition: 1,
        create_options: 0,
        name_offset: 0x78,
        name_length: name.len() as u16,
        create_contexts_offset: if lease.is_some() {
            0x78 + name_padded.len() as u32
        } else {
            0
        },
        create_contexts_length: contexts.len() as u32,
        name: name_padded,
        create_contexts: contexts,
    }
    .write_to(&mut body)
    .expect("create");
    body
}

fn close_body(file_id: FileId) -> Vec<u8> {
    let mut body = Vec::new();
    CloseRequest {
        structure_size: 24,
        flags: 0,
        reserved: 0,
        file_id,
    }
    .write_to(&mut body)
    .expect("close");
    body
}

fn ack_body(state: u32) -> Vec<u8> {
    let mut body = Vec::new();
    LeaseBreakAck {
        structure_size: 36,
        reserved: 0,
        flags: 0,
        lease_key: LEASE_KEY,
        lease_state: state,
        lease_duration: 0,
    }
    .write_to(&mut body)
    .expect("ack");
    body
}

async fn server() -> Arc<ServerState> {
    serve(MemFsBackend::new().with_file("f.txt", b"data")).await
}

/// A server with the public share `home` on `backend`.
async fn serve(backend: impl crate::ShareBackend) -> Arc<ServerState> {
    let server = SmbServer::builder()
        .listen("127.0.0.1:0".parse().unwrap())
        .share(Share::new("home", backend).public())
        .build()
        .expect("build");
    server.state()
}

/// A server whose `home` share holds f.txt, and a view of its files.
async fn server_with_files() -> (Arc<ServerState>, MemFsBackend) {
    let backend = MemFsBackend::new().with_file("f.txt", b"data");
    (serve(backend.clone()).await, backend)
}

/// Whether an open on `home` has f.txt as its name.
async fn f_is_open(state: &Arc<ServerState>) -> bool {
    let share = state.find_share("home").await.expect("share");
    share.files.path_is_open(&"f.txt".parse().unwrap(), false)
}

/// A holder with RH on f.txt that shares read and write only, and a waiter
/// whose CREATE for DELETE went asynchronous. Returns the holder's FileId
/// and the AsyncId of the waiting CREATE.
async fn waiting_create(
    state: &Arc<ServerState>,
    waiter_signed: bool,
) -> (Peer, FileId, Peer, u64) {
    let mut holder = Peer::new(state, false).await;
    let (_, reply) = holder
        .request(
            state,
            Command::Create,
            &create_body(READ_WRITE, SHARE_READ_WRITE, true),
        )
        .await;
    assert_eq!(status(&reply), 0);
    let held = CreateResponse::parse(&reply[SMB2_HEADER_LEN..]).expect("create response");
    let mut waiter = Peer::new(state, waiter_signed).await;
    let (_, interim) = waiter
        .request(
            state,
            Command::Create,
            &create_body(DELETE | READ_ATTRIBUTES, 0x7, false),
        )
        .await;
    assert_eq!(status(&interim), ntstatus::STATUS_PENDING);
    let async_id = header(&interim).async_id().expect("an AsyncId");
    (holder, held.file_id, waiter, async_id)
}

#[tokio::test]
async fn interim_and_final_responses_follow_the_async_rules() {
    let state = server().await;
    let (mut holder, held, mut waiter, async_id) = waiting_create(&state, true).await;

    let notice = holder.rx.try_recv().expect("break sent");
    let n = LeaseBreakNotification::parse(&notice[SMB2_HEADER_LEN..]).expect("break");
    assert_eq!(n.flags, LeaseBreakNotification::FLAG_ACK_REQUIRED);
    assert_eq!((n.current_lease_state, n.new_lease_state), (RH, 0x1));

    let (_, closed) = holder
        .request(&state, Command::Close, &close_body(held))
        .await;
    assert_eq!(status(&closed), 0);
    let last = waiter.next().await;
    let hdr = header(&last);
    assert_eq!(hdr.command, Command::Create);
    assert_eq!(status(&last), 0);
    assert_ne!(hdr.flags & SMB2_FLAGS_ASYNC_COMMAND, 0);
    assert_eq!(hdr.async_id(), Some(async_id));
    assert_eq!(hdr.credit_request_response, 0);
    assert_ne!(hdr.flags & SMB2_FLAGS_SIGNED, 0);
    assert!(verify(&last, &KEY, SigningAlgo::AesCmac).is_ok());
    assert_eq!(waiter.conn.pending.len(), 0);
}

#[tokio::test]
async fn an_interim_response_grants_credits_and_is_never_signed() {
    let state = server().await;
    let mut holder = Peer::new(&state, false).await;
    holder
        .request(
            &state,
            Command::Create,
            &create_body(READ_WRITE, SHARE_READ_WRITE, true),
        )
        .await;
    let mut waiter = Peer::new(&state, true).await;
    let (mid, interim) = waiter
        .request(
            &state,
            Command::Create,
            &create_body(DELETE | READ_ATTRIBUTES, 0x7, false),
        )
        .await;
    let hdr = header(&interim);
    assert_eq!(hdr.channel_sequence_status, ntstatus::STATUS_PENDING);
    assert_ne!(hdr.flags & SMB2_FLAGS_ASYNC_COMMAND, 0);
    assert_eq!(hdr.flags & SMB2_FLAGS_SIGNED, 0);
    assert!(hdr.async_id().is_some_and(|id| id != 0));
    assert_eq!(hdr.message_id, mid);
    assert_ne!(hdr.credit_request_response, 0);
    // An ERROR body with no data.
    assert_eq!(interim.len(), SMB2_HEADER_LEN + 8);
}

#[tokio::test]
async fn credits_last_for_many_requests_after_one_that_keeps_waiting() {
    let state = server().await;
    let (_holder, _held, mut waiter, _) = waiting_create(&state, false).await;
    // Some clients send no MessageId more than their credits past their
    // oldest unanswered request.
    let oldest = 1;
    let mut credits = u64::from(START_CREDITS);
    waiter.credit_request = 256;
    for sent in 0..2048 {
        let (mid, reply) = waiter.request(&state, Command::Echo, &[4, 0, 0, 0]).await;
        assert!(mid - oldest <= credits, "out of credits after {sent}");
        credits = credits - 1 + u64::from(header(&reply).credit_request_response);
    }
    assert_eq!(waiter.conn.pending.len(), 1);
}

#[tokio::test]
async fn a_compound_frame_ends_with_the_interim_response() {
    let state = server().await;
    let mut holder = Peer::new(&state, false).await;
    holder
        .request(
            &state,
            Command::Create,
            &create_body(READ_WRITE, SHARE_READ_WRITE, true),
        )
        .await;
    let mut waiter = Peer::new(&state, false).await;
    let (_, mut echo) = waiter.message(Command::Echo, &[4, 0, 0, 0]);
    let (create_mid, create) = waiter.message(
        Command::Create,
        &create_body(DELETE | READ_ATTRIBUTES, 0x7, false),
    );
    echo.resize(echo.len().next_multiple_of(8), 0);
    let next = echo.len() as u32;
    echo[0x14..0x18].copy_from_slice(&next.to_le_bytes());
    echo.extend_from_slice(&create);
    let frame = waiter.dispatch(&state, &echo).await.expect("a response");
    let first = header(&frame);
    assert_eq!(first.command, Command::Echo);
    assert_eq!(first.channel_sequence_status, 0);
    let second = &frame[first.next_command as usize..];
    let hdr = header(second);
    assert_eq!(hdr.command, Command::Create);
    assert_eq!(hdr.channel_sequence_status, ntstatus::STATUS_PENDING);
    assert_eq!(hdr.message_id, create_mid);
    assert!(hdr.async_id().is_some_and(|id| id != 0));
    assert_eq!(hdr.next_command, 0);
}

#[tokio::test(start_paused = true)]
async fn an_unacknowledged_break_times_out_and_the_wait_ends() {
    let state = server().await;
    let started = tokio::time::Instant::now();
    let (mut holder, _held, mut waiter, async_id) = waiting_create(&state, false).await;
    assert!(holder.rx.try_recv().is_some(), "break sent");

    // The holder keeps its handle and never acknowledges.
    let last = waiter.next().await;
    assert!(started.elapsed() >= LEASE_BREAK_TIMEOUT);
    assert!(started.elapsed() < LEASE_BREAK_TIMEOUT + Duration::from_secs(5));
    assert_eq!(header(&last).async_id(), Some(async_id));
    assert_eq!(status(&last), ntstatus::STATUS_SHARING_VIOLATION);
    assert!(
        holder.rx.try_recv().is_none(),
        "nothing more for the holder"
    );

    // The lease dropped to NONE: nothing is left to acknowledge.
    let (_, reply) = holder
        .request(&state, Command::OplockBreak, &ack_body(0x1))
        .await;
    assert_eq!(status(&reply), ntstatus::STATUS_UNSUCCESSFUL);
}

#[tokio::test(start_paused = true)]
async fn an_acknowledgment_stops_the_timer() {
    let state = server().await;
    let (mut holder, _held, mut waiter, _mid) = waiting_create(&state, false).await;
    assert!(holder.rx.try_recv().is_some(), "break sent");
    let (_, reply) = holder
        .request(&state, Command::OplockBreak, &ack_body(0x1))
        .await;
    assert_eq!(status(&reply), 0);
    assert_eq!(
        LeaseBreakAck::parse(&reply[SMB2_HEADER_LEN..])
            .expect("ack response")
            .lease_state,
        0x1
    );
    // The holder kept its handle, so the waiting CREATE fails at once.
    assert_eq!(
        status(&waiter.next().await),
        ntstatus::STATUS_SHARING_VIOLATION
    );
    tokio::time::sleep(LEASE_BREAK_TIMEOUT * 2).await;
    assert!(holder.rx.try_recv().is_none());
    // Still R after the timeout would have passed: a write breaks it from R.
    let (_, reply) = waiter
        .request(
            &state,
            Command::Create,
            &create_body(READ_WRITE, 0x7, false),
        )
        .await;
    assert_eq!(status(&reply), 0);
    let opened = CreateResponse::parse(&reply[SMB2_HEADER_LEN..]).expect("create response");
    let mut write = Vec::new();
    WriteRequest {
        structure_size: 49,
        data_offset: WriteRequest::STANDARD_DATA_OFFSET,
        length: 1,
        offset: 0,
        file_id: opened.file_id,
        channel: 0,
        remaining_bytes: 0,
        write_channel_info_offset: 0,
        write_channel_info_length: 0,
        flags: 0,
        data: vec![b'x'],
    }
    .write_to(&mut write)
    .expect("write");
    let (_, reply) = waiter.request(&state, Command::Write, &write).await;
    assert_eq!(status(&reply), 0);
    let notice = holder.rx.try_recv().expect("break from R");
    let n = LeaseBreakNotification::parse(&notice[SMB2_HEADER_LEN..]).expect("break");
    assert_eq!(
        (n.flags, n.current_lease_state, n.new_lease_state),
        (0, 0x1, 0)
    );
}

#[tokio::test]
async fn a_break_no_connection_takes_drops_the_lease_and_ends_the_wait() {
    let state = server().await;
    let mut holder = Peer::new(&state, false).await;
    holder
        .request(
            &state,
            Command::Create,
            &create_body(READ_WRITE, SHARE_READ_WRITE, true),
        )
        .await;
    holder.conn.outbound.close();
    let mut waiter = Peer::new(&state, false).await;
    let (_, reply) = waiter
        .request(
            &state,
            Command::Create,
            &create_body(DELETE | READ_ATTRIBUTES, 0x7, false),
        )
        .await;
    // Either the CREATE noticed the failed delivery before it went
    // asynchronous, or its final response follows.
    let last = if status(&reply) == ntstatus::STATUS_PENDING {
        waiter.next().await
    } else {
        reply
    };
    assert_eq!(status(&last), ntstatus::STATUS_SHARING_VIOLATION);
    let (_, reply) = holder
        .request(&state, Command::OplockBreak, &ack_body(0x1))
        .await;
    assert_eq!(status(&reply), ntstatus::STATUS_UNSUCCESSFUL);
}

#[tokio::test]
async fn cancel_from_another_session_is_ignored() {
    let state = server().await;
    let (_holder, _held, mut waiter, async_id) = waiting_create(&state, false).await;
    // The waiting CREATE was the waiter's first request.
    let mid = 1;
    let cancel = waiter.message_with(Command::Cancel, mid, 2, &[4, 0, 0, 0]);
    assert!(waiter.dispatch(&state, &cancel).await.is_none());
    tokio::task::yield_now().await;
    assert!(waiter.rx.try_recv().is_none());
    assert_eq!(waiter.conn.pending.len(), 1);

    let cancel = waiter.message_with(Command::Cancel, mid, 1, &[4, 0, 0, 0]);
    assert!(waiter.dispatch(&state, &cancel).await.is_none());
    let last = waiter.next().await;
    assert_eq!(status(&last), ntstatus::STATUS_CANCELLED);
    assert_eq!(header(&last).async_id(), Some(async_id));
}

#[tokio::test]
async fn logoff_ends_a_waiting_create_with_its_session() {
    let state = server().await;
    let (_holder, _held, mut waiter, async_id) = waiting_create(&state, true).await;
    let (_, reply) = waiter.request(&state, Command::Logoff, &[4, 0, 0, 0]).await;
    assert_eq!(status(&reply), 0);
    let last = waiter.next().await;
    assert_eq!(header(&last).async_id(), Some(async_id));
    assert_eq!(status(&last), ntstatus::STATUS_USER_SESSION_DELETED);
    // Signed with the key of the session it came on.
    assert!(verify(&last, &KEY, SigningAlgo::AesCmac).is_ok());
}

#[tokio::test]
async fn tree_disconnect_ends_a_waiting_create_with_its_tree() {
    let state = server().await;
    let (_holder, _held, mut waiter, async_id) = waiting_create(&state, false).await;
    let (_, reply) = waiter
        .request(&state, Command::TreeDisconnect, &[4, 0, 0, 0])
        .await;
    assert_eq!(status(&reply), 0);
    let last = waiter.next().await;
    assert_eq!(header(&last).async_id(), Some(async_id));
    assert_eq!(status(&last), ntstatus::STATUS_NETWORK_NAME_DELETED);
}

#[tokio::test]
async fn connection_teardown_cancels_waiting_requests() {
    let state = server().await;
    let (_holder, _held, mut waiter, async_id) = waiting_create(&state, false).await;
    assert_eq!(waiter.conn.pending.len(), 1);
    waiter.conn.pending.shutdown(Duration::from_secs(1)).await;
    let last = waiter.next().await;
    assert_eq!(header(&last).async_id(), Some(async_id));
    assert_eq!(status(&last), ntstatus::STATUS_CANCELLED);
    assert_eq!(waiter.conn.pending.len(), 0);
}

/// `messages` chained into one compound frame.
fn compound(messages: &[Vec<u8>]) -> Vec<u8> {
    let mut frame = Vec::new();
    for (index, msg) in messages.iter().enumerate() {
        let mut msg = msg.clone();
        if index + 1 < messages.len() {
            msg.resize(msg.len().next_multiple_of(8), 0);
            let next = msg.len() as u32;
            msg[0x14..0x18].copy_from_slice(&next.to_le_bytes());
        }
        frame.extend_from_slice(&msg);
    }
    frame
}

fn write_body(file_id: FileId, data: Vec<u8>) -> Vec<u8> {
    let mut body = Vec::new();
    WriteRequest {
        structure_size: 49,
        data_offset: WriteRequest::STANDARD_DATA_OFFSET,
        length: data.len() as u32,
        offset: 0,
        file_id,
        channel: 0,
        remaining_bytes: 0,
        write_channel_info_offset: 0,
        write_channel_info_length: 0,
        flags: 0,
        data,
    }
    .write_to(&mut body)
    .expect("write");
    body
}

/// A holder with RH on f.txt that shares read and write only.
async fn holder(state: &Arc<ServerState>) -> Peer {
    let mut holder = Peer::new(state, false).await;
    let (_, reply) = holder
        .request(
            state,
            Command::Create,
            &create_body(READ_WRITE, SHARE_READ_WRITE, true),
        )
        .await;
    assert_eq!(status(&reply), 0);
    holder
}

#[tokio::test]
async fn a_waiting_request_holds_only_itself_and_what_follows_it() {
    let state = server().await;
    let _holder = holder(&state).await;
    const BIG: usize = 256 * 1024;

    let mut waiter = Peer::new(&state, false).await;
    let (_, write) = waiter.message(Command::Write, &write_body(FileId::new(9, 9), vec![0; BIG]));
    let (_, create) = waiter.message(
        Command::Create,
        &create_body(DELETE | READ_ATTRIBUTES, 0x7, false),
    );
    let create_len = create.len();
    waiter
        .dispatch(&state, &compound(&[write, create]))
        .await
        .expect("a response");
    assert_eq!(waiter.conn.pending.held_bytes(), create_len);

    let mut waiter = Peer::new(&state, false).await;
    let (_, create) = waiter.message(
        Command::Create,
        &create_body(DELETE | READ_ATTRIBUTES, 0x7, false),
    );
    let (_, write) = waiter.message(Command::Write, &write_body(FileId::new(9, 9), vec![0; BIG]));
    let frame = compound(&[create, write]);
    waiter.dispatch(&state, &frame).await.expect("a response");
    assert_eq!(waiter.conn.pending.held_bytes(), frame.len());
}

#[tokio::test]
async fn a_further_break_follows_the_acknowledgment_response() {
    let state = server().await;
    let (mut holder, _held, _waiter, _) = waiting_create(&state, false).await;
    assert!(holder.rx.try_recv().is_some(), "break to R sent");

    // A write during the break needs no read caching.
    let mut writer = Peer::new(&state, false).await;
    let (_, reply) = writer
        .request(
            &state,
            Command::Create,
            &create_body(READ_WRITE, 0x7, false),
        )
        .await;
    let opened = CreateResponse::parse(&reply[SMB2_HEADER_LEN..]).expect("create response");
    let (_, reply) = writer
        .request(
            &state,
            Command::Write,
            &write_body(opened.file_id, vec![b'x']),
        )
        .await;
    assert_eq!(status(&reply), 0);
    assert!(holder.rx.try_recv().is_none());

    let (_, ack) = holder.message(Command::OplockBreak, &ack_body(0x1));
    let out = dispatch_frame(&state, &holder.conn, &ack)
        .await
        .expect("a response");
    assert_eq!(status(&out.bytes), 0);
    assert!(
        holder.rx.try_recv().is_none(),
        "nothing goes out before the response is queued"
    );
    drop(out.after_send);
    let notice = holder.rx.try_recv().expect("break on to NONE");
    let n = LeaseBreakNotification::parse(&notice[SMB2_HEADER_LEN..]).expect("break");
    assert_eq!(
        (n.flags, n.current_lease_state, n.new_lease_state),
        (0, 0x1, 0)
    );
}

#[tokio::test]
async fn a_create_past_the_waiting_limit_is_refused() {
    let state = server().await;
    let _holder = holder(&state).await;
    let mut waiter = Peer::new(&state, false).await;
    let body = create_body(DELETE | READ_ATTRIBUTES, 0x7, false);
    for _ in 0..crate::conn::pending::MAX_PENDING_REQUESTS {
        let (_, reply) = waiter.request(&state, Command::Create, &body).await;
        assert_eq!(status(&reply), ntstatus::STATUS_PENDING);
    }
    let (_, reply) = waiter.request(&state, Command::Create, &body).await;
    assert_eq!(status(&reply), ntstatus::STATUS_INSUFFICIENT_RESOURCES);
    assert_eq!(
        waiter.conn.pending.len(),
        crate::conn::pending::MAX_PENDING_REQUESTS
    );
}

/// A holder with RWH on f.txt, sharing everything, and a waiter whose open
/// for reading and writing waits for write caching to be given up.
async fn waiting_for_write_caching(state: &Arc<ServerState>) -> (Peer, Peer) {
    let mut holder = Peer::new(state, false).await;
    let (_, reply) = holder
        .request(
            state,
            Command::Create,
            &create_body_with(READ_WRITE, 0x7, Some(0x7)),
        )
        .await;
    assert_eq!(status(&reply), 0);
    let mut waiter = Peer::new(state, false).await;
    let (_, interim) = waiter
        .request(state, Command::Create, &create_body(READ_WRITE, 0x7, false))
        .await;
    assert_eq!(status(&interim), ntstatus::STATUS_PENDING);
    let notice = holder.rx.try_recv().expect("write break");
    let n = LeaseBreakNotification::parse(&notice[SMB2_HEADER_LEN..]).expect("break");
    assert_eq!((n.current_lease_state, n.new_lease_state), (0x7, RH));
    (holder, waiter)
}

#[tokio::test(start_paused = true)]
async fn a_waiting_open_goes_ahead_once_an_unacknowledged_write_break_times_out() {
    let state = server().await;
    let started = tokio::time::Instant::now();
    let (mut holder, mut waiter) = waiting_for_write_caching(&state).await;
    let last = waiter.next().await;
    assert_eq!(status(&last), 0);
    assert!(started.elapsed() >= LEASE_BREAK_TIMEOUT);
    // The lease dropped to NONE: nothing is left to acknowledge.
    let (_, reply) = holder
        .request(&state, Command::OplockBreak, &ack_body(RH))
        .await;
    assert_eq!(status(&reply), ntstatus::STATUS_UNSUCCESSFUL);
}

#[tokio::test]
async fn a_cancelled_open_waiting_in_the_table_leaves_it() {
    let state = server().await;
    let (holder, mut waiter) = waiting_for_write_caching(&state).await;
    let share = state.find_share("home").await.expect("share");
    let cancel = waiter.message_with(Command::Cancel, 1, 1, &[4, 0, 0, 0]);
    assert!(waiter.dispatch(&state, &cancel).await.is_none());
    assert_eq!(status(&waiter.next().await), ntstatus::STATUS_CANCELLED);
    // Only the holder's open is left on the file.
    holder.conn.close_all(None).await;
    assert!(!share.files.path_is_open(&"f.txt".parse().unwrap(), false));
}

#[tokio::test]
async fn teardown_ends_an_open_waiting_in_the_table() {
    let (state, files) = server_with_files().await;
    let (holder, mut waiter) = waiting_for_write_caching(&state).await;
    assert_eq!(files.open_handles(), 2);
    waiter.conn.pending.shutdown(Duration::from_secs(1)).await;
    assert_eq!(status(&waiter.next().await), ntstatus::STATUS_CANCELLED);
    assert_eq!(
        files.open_handles(),
        1,
        "the waiting open's handle is closed"
    );
    holder.conn.close_all(None).await;
    assert!(!f_is_open(&state).await, "and its table entry is gone");
}

#[tokio::test]
async fn logoff_and_tree_disconnect_end_an_open_waiting_in_the_table() {
    for command in [Command::Logoff, Command::TreeDisconnect] {
        let (state, files) = server_with_files().await;
        let (_holder, mut waiter) = waiting_for_write_caching(&state).await;
        let (_, reply) = waiter.request(&state, command, &[4, 0, 0, 0]).await;
        assert_eq!(status(&reply), 0);
        let expected = match command {
            Command::Logoff => ntstatus::STATUS_USER_SESSION_DELETED,
            _ => ntstatus::STATUS_NETWORK_NAME_DELETED,
        };
        assert_eq!(status(&waiter.next().await), expected, "{command:?}");
        assert_eq!(files.open_handles(), 1, "{command:?}");
    }
}

#[tokio::test]
async fn a_holder_that_closes_instead_of_acknowledging_lets_the_open_go_ahead() {
    let (state, files) = server_with_files().await;
    let (holder, mut waiter) = waiting_for_write_caching(&state).await;
    holder.conn.close_all(None).await;
    assert_eq!(status(&waiter.next().await), 0);
    assert_eq!(files.open_handles(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_wait_whose_timer_is_lost_gives_up_and_closes_what_it_opened() {
    let (state, files) = server_with_files().await;
    let (_holder, mut waiter) = waiting_for_write_caching(&state).await;
    let share = state.find_share("home").await.expect("share");
    // Let the timer start, then lose it.
    tokio::task::yield_now().await;
    share.files.stop_timers();
    let started = tokio::time::Instant::now();
    let last = waiter.next().await;
    assert_eq!(status(&last), ntstatus::STATUS_SHARING_VIOLATION);
    assert!(started.elapsed() > LEASE_BREAK_TIMEOUT);
    assert!(started.elapsed() <= crate::files::MAX_BREAK_WAIT);
    assert_eq!(files.open_handles(), 1);
}

/// Memory backend whose next `misses` plain opens report the file missing,
/// as if it appeared just after.
struct LateFile {
    inner: MemFsBackend,
    misses: Arc<std::sync::atomic::AtomicUsize>,
}

#[async_trait::async_trait]
impl crate::ShareBackend for LateFile {
    async fn open(
        &self,
        path: &crate::SmbPath,
        opts: crate::OpenOptions,
    ) -> crate::SmbResult<(Box<dyn crate::Handle>, crate::OpenAction)> {
        self.open_with_mode(path, opts, false).await
    }

    #[doc(hidden)]
    async fn open_with_mode(
        &self,
        path: &crate::SmbPath,
        opts: crate::OpenOptions,
        metadata_only: bool,
    ) -> crate::SmbResult<(Box<dyn crate::Handle>, crate::OpenAction)> {
        let miss = opts.intent == crate::OpenIntent::Open
            && self
                .misses
                .fetch_update(
                    std::sync::atomic::Ordering::AcqRel,
                    std::sync::atomic::Ordering::Acquire,
                    |n| n.checked_sub(1),
                )
                .is_ok();
        if miss {
            return Err(crate::SmbError::NotFound);
        }
        self.inner.open_with_mode(path, opts, metadata_only).await
    }

    async fn can_delete(&self, path: &crate::SmbPath) -> crate::SmbResult<()> {
        self.inner.can_delete(path).await
    }

    async fn unlink(&self, path: &crate::SmbPath) -> crate::SmbResult<()> {
        self.inner.unlink(path).await
    }

    async fn rename(
        &self,
        from: &crate::SmbPath,
        to: &crate::SmbPath,
        replace: bool,
    ) -> crate::SmbResult<()> {
        self.inner.rename(from, to, replace).await
    }

    #[doc(hidden)]
    async fn rename_open_entry(
        &self,
        from: &crate::SmbPath,
        to: &crate::SmbPath,
        replace: bool,
        expected_source_index: u64,
    ) -> crate::SmbResult<crate::RenameOutcome> {
        self.inner
            .rename_open_entry(from, to, replace, expected_source_index)
            .await
    }

    fn capabilities(&self) -> crate::BackendCapabilities {
        self.inner.capabilities()
    }
}

#[tokio::test]
async fn an_overwrite_that_finds_no_file_and_then_one_still_waits_before_truncating() {
    let files = MemFsBackend::new().with_file("f.txt", b"data");
    let misses = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let state = serve(LateFile {
        inner: files.clone(),
        misses: Arc::clone(&misses),
    })
    .await;
    let mut holder = Peer::new(&state, false).await;
    let (_, reply) = holder
        .request(
            &state,
            Command::Create,
            &create_body_with(READ_WRITE, 0x7, Some(0x7)),
        )
        .await;
    assert_eq!(status(&reply), 0);

    misses.store(1, std::sync::atomic::Ordering::Release);
    let mut waiter = Peer::new(&state, false).await;
    let mut body = create_body(READ_WRITE, 0x7, false);
    // CreateDisposition FILE_OVERWRITE_IF.
    body[36..40].copy_from_slice(&5u32.to_le_bytes());
    let (_, interim) = waiter.request(&state, Command::Create, &body).await;
    assert_eq!(status(&interim), ntstatus::STATUS_PENDING);
    let size = async || {
        let path: crate::SmbPath = "f.txt".parse().unwrap();
        let (handle, _) = files
            .open(&path, crate::OpenOptions::default())
            .await
            .unwrap();
        let size = handle.stat().await.unwrap().end_of_file;
        handle.close().await.unwrap();
        size
    };
    assert_eq!(
        size().await,
        4,
        "nothing truncated while the holder caches writes"
    );

    let (_, reply) = holder
        .request(&state, Command::OplockBreak, &ack_body(0))
        .await;
    assert_eq!(status(&reply), 0);
    assert_eq!(status(&waiter.next().await), 0);
    assert_eq!(size().await, 0);
}

#[tokio::test(start_paused = true)]
async fn blocking_lock_ends_on_lease_close_timeout_or_disconnect() {
    for end in ["close", "timeout", "disconnect", "lost timer", "range"] {
        let state = server().await;
        let mut holder = Peer::new(&state, false).await;
        let (_, held) = holder
            .request(
                &state,
                Command::Create,
                &create_body_with(READ_WRITE, 7, Some(7)),
            )
            .await;
        let held = CreateResponse::parse(&held[SMB2_HEADER_LEN..]).unwrap();
        if end == "range" {
            let body = lock_body(held.file_id, 0, LockElement::FLAG_EXCLUSIVE_LOCK);
            let (_, reply) = holder.request(&state, Command::Lock, &body).await;
            assert_eq!(status(&reply), 0);
        }
        let mut waiter = Peer::new(&state, true).await;
        let (_, opened) = waiter
            .request(
                &state,
                Command::Create,
                &create_body(READ_ATTRIBUTES, 7, false),
            )
            .await;
        let opened = CreateResponse::parse(&opened[SMB2_HEADER_LEN..]).unwrap();
        let body = lock_body(opened.file_id, 0, LockElement::FLAG_SHARED_LOCK);
        let started = tokio::time::Instant::now();
        let (_, interim) = waiter.request(&state, Command::Lock, &body).await;
        assert_eq!(status(&interim), ntstatus::STATUS_PENDING);
        assert!(holder.rx.try_recv().is_some());
        assert_eq!(waiter.conn.pending.len(), 1);
        let expected = match end {
            "close" => {
                let (_, reply) = holder
                    .request(&state, Command::Close, &close_body(held.file_id))
                    .await;
                assert_eq!(status(&reply), 0);
                0
            }
            "range" => {
                // The write break expires, but the conflicting range remains.
                tokio::time::sleep(crate::files::MAX_BREAK_WAIT * 2).await;
                assert_eq!(waiter.conn.pending.len(), 1);
                let body = lock_body(held.file_id, 0, LockElement::FLAG_UNLOCK);
                let (_, reply) = holder.request(&state, Command::Lock, &body).await;
                assert_eq!(status(&reply), 0);
                0
            }
            "lost timer" => {
                tokio::task::yield_now().await;
                state.find_share("home").await.unwrap().files.stop_timers();
                ntstatus::STATUS_LOCK_NOT_GRANTED
            }
            "disconnect" => {
                waiter.conn.pending.shutdown(Duration::from_secs(1)).await;
                ntstatus::STATUS_CANCELLED
            }
            _ => 0,
        };
        let reply = tokio::time::timeout(
            crate::files::MAX_BREAK_WAIT + Duration::from_secs(1),
            waiter.next(),
        )
        .await
        .unwrap_or_else(|_| panic!("lock stalled on {end}"));
        assert_eq!(status(&reply), expected, "{end}");
        assert_eq!(header(&reply).async_id(), header(&interim).async_id());
        assert!(verify(&reply, &KEY, SigningAlgo::AesCmac).is_ok());
        assert_eq!(
            started.elapsed() >= LEASE_BREAK_TIMEOUT,
            matches!(end, "timeout" | "lost timer" | "range")
        );
        if end == "lost timer" {
            assert!(started.elapsed() <= crate::files::MAX_BREAK_WAIT);
        }
        assert_eq!(waiter.conn.pending.len(), 0);
        assert_eq!(waiter.conn.pending.held_bytes(), 0);
    }
}

fn lock_body(file_id: FileId, offset: u64, flags: u32) -> Vec<u8> {
    let mut body = Vec::new();
    LockRequest {
        structure_size: 48,
        lock_count: 1,
        lock_sequence: 0,
        file_id,
        locks: vec![LockElement {
            offset,
            length: 1,
            flags,
            reserved: 0,
        }],
    }
    .write_to(&mut body)
    .unwrap();
    body
}

async fn open_for_lock(state: &Arc<ServerState>, peer: &mut Peer) -> FileId {
    let open = create_body(READ_WRITE | FILE_WRITE_ATTRIBUTES, 7, false);
    let (_, reply) = peer.request(state, Command::Create, &open).await;
    CreateResponse::parse(&reply[SMB2_HEADER_LEN..])
        .unwrap()
        .file_id
}

#[tokio::test(start_paused = true)]
async fn lock_retry_behind_set_info_does_not_delay_revocation() {
    let backend = Gated::new(MemFsBackend::new().with_file("f.txt", b"data"));
    let server = SmbServer::builder()
        .listen("127.0.0.1:0".parse().unwrap())
        .user("alice", "password")
        .share(Share::new("home", backend.clone()).user("alice", crate::Access::ReadWrite))
        .build()
        .unwrap();
    let state = server.state();
    let mut waiter = Peer::new(&state, true).await;
    let mut holder = Peer::new(&state, true).await;
    state.active_connections.register(&waiter.conn).await;
    state.active_connections.register(&holder.conn).await;
    // Put the stalled connection first in the revocation sweep.
    if Arc::ptr_eq(&state.active_connections.live().await[0], &holder.conn) {
        std::mem::swap(&mut waiter, &mut holder);
    }
    let a = open_for_lock(&state, &mut holder).await;
    let b = open_for_lock(&state, &mut waiter).await;
    let take = LockElement::FLAG_EXCLUSIVE_LOCK;
    let (_, held) = holder
        .request(&state, Command::Lock, &lock_body(a, 0, take))
        .await;
    assert_eq!(status(&held), 0);
    let (_, interim) = waiter
        .request(&state, Command::Lock, &lock_body(b, 0, take))
        .await;
    assert_eq!(status(&interim), ntstatus::STATUS_PENDING);

    let mut body = Vec::new();
    SetInfoRequest {
        structure_size: 33,
        info_type: 1,
        file_information_class: crate::info_class::FILE_BASIC_INFORMATION,
        buffer_length: 40,
        buffer_offset: 0x60,
        reserved: 0,
        additional_information: 0,
        file_id: b,
        buffer: vec![0; 40],
    }
    .write_to(&mut body)
    .unwrap();
    let gate = backend.arm(Op::Stat);
    let (_, frame) = waiter.message(Command::SetInfo, &body);
    let set = dispatch_frame(&state, &waiter.conn, &frame);
    tokio::pin!(set);
    tokio::select! {
        () = gate.reached() => {}
        _ = &mut set => panic!("SET_INFO ended before stat"),
    }

    // On this single-threaded runtime the retry polls the open before
    // the test can resume from the wakeup.
    let (awake, reached) = tokio::sync::oneshot::channel();
    *waiter.conn.pending.before_lock_retry.lock().unwrap() = Some(Box::new(move || {
        awake.send(()).unwrap();
    }));
    let unlock = lock_body(a, 0, LockElement::FLAG_UNLOCK);
    let (_, reply) = holder.request(&state, Command::Lock, &unlock).await;
    assert_eq!(status(&reply), 0);
    let limit = Duration::from_secs(1);
    tokio::time::timeout(limit, reached).await.unwrap().unwrap();

    let config = server.config_handle();
    let remove = config.remove_user("alice");
    tokio::pin!(remove);
    assert!(tokio::time::timeout(limit, &mut remove).await.is_err());
    let (_, reply) = holder
        .request(&state, Command::Lock, &lock_body(a, 0, take))
        .await;
    assert_eq!(status(&reply), ntstatus::STATUS_USER_SESSION_DELETED);
    let reply = tokio::time::timeout(limit, waiter.rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status(&reply), ntstatus::STATUS_RANGE_NOT_LOCKED);
    gate.release();
    assert_eq!(status(&set.await.unwrap().bytes), 0);
    remove.await.unwrap();
    assert!(!f_is_open(&state).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_before_unlock_stops_an_awake_lock_waiter() {
    cancel_awake_lock_waiter(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_before_close_stops_an_awake_lock_waiter() {
    cancel_awake_lock_waiter(true).await;
}

async fn cancel_awake_lock_waiter(close: bool) {
    let state = server().await;
    let mut holder = Peer::new(&state, false).await;
    let mut waiter = Peer::new(&state, false).await;
    let a = open_for_lock(&state, &mut holder).await;
    let b = open_for_lock(&state, &mut waiter).await;
    let take = LockElement::FLAG_EXCLUSIVE_LOCK | LockElement::FLAG_FAIL_IMMEDIATELY;
    let unlock = LockElement::FLAG_UNLOCK;
    let mut lock = async |offset, flags| {
        let (_, reply) = holder
            .request(&state, Command::Lock, &lock_body(a, offset, flags))
            .await;
        assert_eq!(status(&reply), 0);
    };
    lock(0, take).await;
    lock(1, take).await;
    let (mid, interim) = waiter
        .request(
            &state,
            Command::Lock,
            &lock_body(b, 0, LockElement::FLAG_EXCLUSIVE_LOCK),
        )
        .await;
    assert_eq!(status(&interim), ntstatus::STATUS_PENDING);

    // An unrelated unlock wakes the retry. Pause it after it polls for
    // cancellation but before it checks whether byte zero is free.
    let (awake, reached) = tokio::sync::oneshot::channel();
    let (resume, paused) = std::sync::mpsc::channel();
    let limit = Duration::from_secs(2);
    *waiter.conn.pending.before_lock_retry.lock().unwrap() = Some(Box::new(move || {
        awake.send(()).unwrap();
        paused.recv_timeout(limit).unwrap();
    }));
    lock(1, unlock).await;
    tokio::time::timeout(limit, reached).await.unwrap().unwrap();
    let cancel = waiter.message_with(Command::Cancel, mid, 1, &[4, 0, 0, 0]);
    assert!(waiter.dispatch(&state, &cancel).await.is_none());
    if close {
        let (_, reply) = waiter.request(&state, Command::Close, &close_body(b)).await;
        assert_eq!(status(&reply), 0);
    }
    lock(0, unlock).await;
    resume.send(()).unwrap();
    let reply = tokio::time::timeout(limit, waiter.next()).await.unwrap();
    assert_eq!(status(&reply), ntstatus::STATUS_CANCELLED);
    assert_eq!(header(&reply).async_id(), header(&interim).async_id());
    assert_eq!(waiter.conn.pending.len(), 0);
    assert_eq!(waiter.conn.pending.held_bytes(), 0);
    lock(0, take).await;
}
