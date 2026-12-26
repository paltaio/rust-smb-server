//! Request frame size limits and queued response memory.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering};
use std::time::Duration;

use common::client::{Create, FILE_GENERIC_WRITE, FILE_OVERWRITE_IF, write_request};
use common::transport::{
    ECHO_BODY, WAIT, anonymous_tree, assert_closed, assert_open, compound, connect,
    connect_in_session_setup, connect_negotiated, open_file, read_body, read_response, with_share,
};
use common::{build_header, framed, message, start_server};
use smb_server::SmbServer;
use smb_server::ntstatus::STATUS_INVALID_PARAMETER;
use smb_server::wire::header::{Command, Smb2Header};
use smb_server::wire::messages::{CreateResponse, WriteResponse};
use tokio::io::AsyncWriteExt;

/// Records the largest single allocation and the bytes in use.
struct Tracking;

static LARGEST: AtomicUsize = AtomicUsize::new(0);
static LIVE: AtomicIsize = AtomicIsize::new(0);

fn allocated(size: usize) {
    LARGEST.fetch_max(size, Ordering::Relaxed);
    LIVE.fetch_add(size as isize, Ordering::Relaxed);
}

unsafe impl GlobalAlloc for Tracking {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        allocated(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        allocated(layout.size());
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        allocated(new_size);
        LIVE.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as isize, Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: Tracking = Tracking;

/// Held by the tests that read the allocation counters.
static MEASURING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn frames_longer_than_the_negotiated_limit_close_the_connection() {
    let (addr, handle) = start_server(SmbServer::builder()).await;
    let mut before_negotiate = connect(addr).await;
    before_negotiate
        .write_all(&[0, 0x01, 0x20, 0x00])
        .await
        .expect("write");
    let mut negotiated = connect_negotiated(addr).await;
    negotiated
        .write_all(&[0, 0xFF, 0xFF, 0xFF])
        .await
        .expect("write");
    assert_closed(&mut before_negotiate, WAIT).await;
    assert_closed(&mut negotiated, WAIT).await;
    handle.abort();
}

#[tokio::test]
async fn small_commands_over_68_kib_close_the_connection() {
    let (addr, handle) = start_server(SmbServer::builder()).await;
    let mut s = connect_in_session_setup(addr).await;

    let mut body = ECHO_BODY.to_vec();
    body.resize(64 * 1024, 0);
    let hdr = build_header(Command::Echo, 2, 0, 0);
    s.write_all(&framed(&message(&hdr, &body)))
        .await
        .expect("write");
    let (hdr, _) = read_response(&mut s).await;
    assert_eq!(hdr.command, Command::Echo);

    body.resize(68 * 1024 + 1, 0);
    let hdr = build_header(Command::Echo, 3, 0, 0);
    s.write_all(&framed(&message(&hdr, &body)))
        .await
        .expect("write");
    assert_closed(&mut s, WAIT).await;
    handle.abort();
}

#[tokio::test]
async fn frame_buffers_grow_with_the_bytes_received() {
    let _measuring = MEASURING.lock().await;
    let (addr, handle) = start_server(SmbServer::builder()).await;
    let mut s = connect_negotiated(addr).await;

    LARGEST.store(0, Ordering::Relaxed);
    let declared: u32 = 1024 * 1024;
    let mut partial = declared.to_be_bytes().to_vec();
    partial.extend_from_slice(&[0xFE; 1000]);
    s.write_all(&partial).await.expect("write");
    assert_open(&mut s, Duration::from_millis(300)).await;
    let largest = LARGEST.load(Ordering::Relaxed);
    assert!(
        largest < declared as usize / 2,
        "largest allocation {largest} bytes"
    );
    handle.abort();
}

#[tokio::test]
async fn responses_a_peer_does_not_read_stay_bounded() {
    let _measuring = MEASURING.lock().await;
    const MIB: u32 = 1024 * 1024;
    let (builder, _td) = with_share(&[("f.txt", &vec![0x5A; MIB as usize])]);
    let (addr, handle) = start_server(builder).await;
    let (mut s, session_id, tree_id) = anonymous_tree(addr).await;
    let file_id = open_file(&mut s, 4, session_id, tree_id, "f.txt").await;

    let mut requests = Vec::new();
    for i in 0..64 {
        let mut hdr = build_header(Command::Read, 5 + 16 * i, session_id, tree_id);
        hdr.credit_charge = 16;
        hdr.credit_request_response = 16;
        requests.extend_from_slice(&framed(&message(&hdr, &read_body(file_id, MIB))));
    }
    let before = LIVE.load(Ordering::Relaxed);
    s.write_all(&requests).await.expect("write");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let pinned = LIVE.load(Ordering::Relaxed) - before;
    assert!(
        pinned < 16 * MIB as isize,
        "{} MiB held for unread responses",
        pinned / MIB as isize
    );
    handle.abort();
}

#[tokio::test]
async fn responses_too_large_for_a_frame_fail_instead_of_wrapping() {
    let _measuring = MEASURING.lock().await;
    const MIB: u32 = 1024 * 1024;
    let (builder, _td) = with_share(&[("f.txt", &vec![0x5A; 8 * MIB as usize])]);
    let (addr, handle) = start_server(builder.max_read_size(8 * MIB)).await;
    let (mut s, session_id, tree_id) = anonymous_tree(addr).await;
    let file_id = open_file(&mut s, 4, session_id, tree_id, "f.txt").await;
    let mut hdr = build_header(Command::Echo, 5, 0, 0);
    hdr.credit_request_response = 1024;
    s.write_all(&framed(&message(&hdr, &ECHO_BODY)))
        .await
        .expect("write");
    read_response(&mut s).await;

    // Two 8 MiB READs: their responses together exceed 16 MiB - 1.
    let read = |message_id| {
        let mut hdr = build_header(Command::Read, message_id, session_id, tree_id);
        hdr.credit_charge = 128;
        message(&hdr, &read_body(file_id, 8 * MIB))
    };
    s.write_all(&compound(&[read(6), read(134)]))
        .await
        .expect("write");
    let (first, frame) = read_response(&mut s).await;
    assert_eq!(first.channel_sequence_status, 0, "first READ");
    let next = first.next_command as usize;
    assert_ne!(next, 0, "two responses");
    let (second, _) = Smb2Header::parse(&frame[next..]).expect("second response");
    assert_eq!(second.channel_sequence_status, STATUS_INVALID_PARAMETER);

    // The stream is still framed correctly.
    let echo = build_header(Command::Echo, 262, 0, 0);
    s.write_all(&framed(&message(&echo, &ECHO_BODY)))
        .await
        .expect("write");
    let (hdr, _) = read_response(&mut s).await;
    assert_eq!(hdr.command, Command::Echo);
    handle.abort();
}

#[tokio::test]
async fn write_of_the_largest_negotiated_size_succeeds() {
    let _measuring = MEASURING.lock().await;
    const MIB: u32 = 1024 * 1024;
    let (builder, td) = with_share(&[]);
    let (addr, handle) = start_server(builder.max_write_size(8 * MIB)).await;
    let (mut s, session_id, tree_id) = anonymous_tree(addr).await;
    let mut hdr = build_header(Command::Echo, 4, 0, 0);
    hdr.credit_request_response = 1024;
    s.write_all(&framed(&message(&hdr, &ECHO_BODY)))
        .await
        .expect("write");
    read_response(&mut s).await;

    let create = Create {
        name: "big.bin",
        access: FILE_GENERIC_WRITE,
        disposition: FILE_OVERWRITE_IF,
        ..Create::default()
    };
    let hdr = build_header(Command::Create, 5, session_id, tree_id);
    s.write_all(&framed(&message(&hdr, &create.body())))
        .await
        .expect("write");
    let (created, frame) = read_response(&mut s).await;
    assert_eq!(created.channel_sequence_status, 0, "CREATE");
    let file_id = CreateResponse::parse(&frame[64..]).expect("create").file_id;

    let data = vec![0xA5; 8 * MIB as usize];
    let mut body = Vec::new();
    write_request(file_id, 0, &data)
        .write_to(&mut body)
        .expect("body");
    let mut hdr = build_header(Command::Write, 6, session_id, tree_id);
    hdr.credit_charge = 128;
    s.write_all(&framed(&message(&hdr, &body)))
        .await
        .expect("write");
    let (written, frame) = read_response(&mut s).await;
    assert_eq!(written.channel_sequence_status, 0, "WRITE");
    let count = WriteResponse::parse(&frame[64..])
        .expect("write response")
        .count;
    assert_eq!(count, 8 * MIB);
    assert_eq!(
        std::fs::read(td.path().join("big.bin")).expect("file"),
        data
    );
    handle.abort();
}

#[tokio::test]
async fn signed_read_write_partial_tcp_framing() {
    use common::auth::{send, spnego_login};
    use common::transport::write_chunks;
    use common::{parse_response_header, smb2_signature, tree_connect_body};
    use smb_server::wire::header::{SMB2_FLAGS_RELATED_OPERATIONS, SMB2_FLAGS_SIGNED};
    use smb_server::wire::messages::{FileId, ReadResponse};
    use smb_server::{Access, LocalFsBackend, Share};

    let _measuring = MEASURING.lock().await;
    let td = tempfile::tempdir().unwrap();
    let share = Share::new("home", LocalFsBackend::new(td.path()).unwrap());
    let builder = SmbServer::builder()
        .user("alice", "password")
        .require_signing(true)
        .share(share.user("alice", Access::ReadWrite));
    let (addr, handle) = start_server(builder).await;
    let mut s = connect_negotiated(addr).await;
    let login = spnego_login(&mut s, 1, 0, "alice", "password").await;
    assert_eq!(login.status, 0);
    let sid = login.session_id;
    let key = &login.key;
    let check = |msg: &[u8], command, mid| {
        let (hdr, _) = parse_response_header(msg);
        assert_eq!((hdr.command, hdr.message_id), (command, mid));
        assert_eq!(hdr.channel_sequence_status, 0);
        assert_ne!(hdr.flags & SMB2_FLAGS_SIGNED, 0);
        assert_eq!(hdr.signature, smb2_signature(msg, key));
        hdr
    };
    check(&login.frame, Command::SessionSetup, 2);
    let hdr = build_header(Command::TreeConnect, 3, sid, 0);
    let tree = send(&mut s, hdr, &tree_connect_body(r"\\server\home"), Some(key)).await;
    let tid = check(&tree, Command::TreeConnect, 3).tree_id().unwrap();
    let create = Create {
        name: "signed.bin",
        disposition: FILE_OVERWRITE_IF,
        ..Create::default()
    };
    let hdr = build_header(Command::Create, 4, sid, tid);
    let created = send(&mut s, hdr, &create.body(), Some(key)).await;
    check(&created, Command::Create, 4);
    let id = CreateResponse::parse(&created[64..]).unwrap().file_id;

    let mut mid = 5;
    for bytewise in [true, false] {
        let first = mid;
        let mut requests = Vec::new();
        let mut sizes = Vec::new();
        let pattern = |seed: u8| (0..259).map(|i| i as u8 ^ seed).collect::<Vec<_>>();
        let standalone = pattern(first as u8);
        let chained = pattern(first as u8 + 1);
        let frames = [
            (&[Command::Write][..], &standalone),
            (&[Command::Read][..], &standalone),
            (
                &[Command::Write, Command::Read, Command::Read][..],
                &chained,
            ),
        ];
        for (commands, data) in frames {
            let mut messages = Vec::new();
            for &command in commands {
                let mut hdr = build_header(command, mid, sid, tid);
                hdr.flags |= SMB2_FLAGS_SIGNED;
                let file = if messages.is_empty() {
                    id
                } else {
                    hdr.flags |= SMB2_FLAGS_RELATED_OPERATIONS;
                    FileId::any()
                };
                let body = if command == Command::Write {
                    let mut body = Vec::new();
                    write_request(file, 0, data).write_to(&mut body).unwrap();
                    body
                } else {
                    read_body(file, data.len() as u32)
                };
                messages.push(message(&hdr, &body));
                mid += 1;
            }
            let mut frame = compound(&messages);
            let mut rest = &mut frame[4..];
            for msg in messages {
                let end = msg.len().next_multiple_of(8).min(rest.len());
                let (part, next) = rest.split_at_mut(end);
                let signature = smb2_signature(part, key);
                part[48..64].copy_from_slice(&signature);
                rest = next;
            }
            // Leave one byte for the chunk that also starts the next header.
            if sizes.is_empty() {
                sizes.push(frame.len() - 1);
            } else {
                sizes.extend([3, frame.len() - 3]);
            }
            requests.extend(frame);
        }
        write_chunks(&mut s, &requests, if bytewise { &[1] } else { &sizes }).await;

        let mut next_mid = first;
        for (commands, data) in frames {
            let (_, frame) = read_response(&mut s).await;
            let mut rest = &frame[..];
            for (index, &command) in commands.iter().enumerate() {
                let next = parse_response_header(rest).0.next_command as usize;
                assert_eq!(next == 0, index + 1 == commands.len());
                let (msg, tail) = rest.split_at(if next == 0 { rest.len() } else { next });
                check(msg, command, next_mid);
                if command == Command::Write {
                    let written = WriteResponse::parse(&msg[64..]).unwrap();
                    assert_eq!(written.count as usize, data.len());
                } else {
                    let read = ReadResponse::parse(&msg[64..]).unwrap();
                    assert_eq!(&read.data, data);
                }
                next_mid += 1;
                rest = tail;
            }
        }
    }
    handle.abort();
}
