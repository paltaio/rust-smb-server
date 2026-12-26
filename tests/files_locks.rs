//! Byte-range locks across opens and connections.

mod common;

use std::time::Duration;

use common::client::*;
use common::parse_response_header;
use smb_server::ntstatus;
use smb_server::wire::header::Command;
use smb_server::wire::messages::{FileId, LockResponse};
use tempfile::tempdir;

const EX_NOW: u32 = LOCK_EXCLUSIVE | LOCK_FAIL_IMMEDIATELY;
const SH_NOW: u32 = LOCK_SHARED | LOCK_FAIL_IMMEDIATELY;

async fn two_opens(td: &std::path::Path) -> (Server, Client, FileId, Client, FileId) {
    std::fs::write(td.join("f.txt"), vec![b'x'; 200]).unwrap();
    let server = Server::public(local(td)).await;
    let mut a = server.client().await;
    let mut b = server.client().await;
    let fa = a.open("f.txt", RW, SHARE_ALL).await.unwrap();
    let fb = b.open("f.txt", RW, SHARE_ALL).await.unwrap();
    (server, a, fa, b, fb)
}

#[tokio::test]
async fn conflicting_locks_and_io_are_refused() {
    let td = tempdir().unwrap();
    let (_server, mut a, fa, mut b, fb) = two_opens(td.path()).await;

    assert_eq!(a.lock(fa, &[(0, 50, LOCK_EXCLUSIVE)]).await, 0);
    assert_eq!(
        b.lock(fb, &[(10, 10, EX_NOW)]).await,
        ntstatus::STATUS_LOCK_NOT_GRANTED
    );
    assert_eq!(
        b.lock(fb, &[(10, 10, SH_NOW)]).await,
        ntstatus::STATUS_LOCK_NOT_GRANTED
    );
    let (mid, id) = pending_lock(&mut b, fb, (10, 10, LOCK_EXCLUSIVE)).await;
    b.cancel(mid, Some(id)).await;
    lock_completed(&mut b, (mid, id), ntstatus::STATUS_CANCELLED).await;
    assert_eq!(
        b.read(fb, 5, 10).await,
        Err(ntstatus::STATUS_FILE_LOCK_CONFLICT)
    );
    assert_eq!(
        b.write(fb, 49, b"zz").await,
        Err(ntstatus::STATUS_FILE_LOCK_CONFLICT)
    );
    assert_eq!(b.read(fb, 50, 10).await.unwrap().len(), 10);
    // The owner keeps reading and writing its range.
    assert_eq!(a.write(fa, 0, b"own").await, Ok(3));
    assert_eq!(a.read(fa, 0, 3).await.unwrap(), b"own");

    // Shared locks admit readers and refuse every writer.
    assert_eq!(b.lock(fb, &[(100, 10, SH_NOW)]).await, 0);
    assert_eq!(a.lock(fa, &[(105, 10, SH_NOW)]).await, 0);
    assert_eq!(a.read(fa, 100, 5).await.unwrap().len(), 5);
    assert_eq!(
        b.write(fb, 100, b"w").await,
        Err(ntstatus::STATUS_FILE_LOCK_CONFLICT)
    );

    assert_eq!(a.lock(fa, &[(0, 50, LOCK_UNLOCK)]).await, 0);
    assert_eq!(b.read(fb, 5, 10).await.unwrap().len(), 10);
}

#[tokio::test]
async fn failed_lock_request_releases_its_earlier_ranges() {
    let td = tempdir().unwrap();
    let (_server, mut a, fa, mut b, fb) = two_opens(td.path()).await;

    assert_eq!(a.lock(fa, &[(100, 10, EX_NOW)]).await, 0);
    assert_eq!(
        b.lock(fb, &[(0, 10, EX_NOW), (100, 10, EX_NOW)]).await,
        ntstatus::STATUS_LOCK_NOT_GRANTED
    );
    assert_eq!(a.lock(fa, &[(0, 10, EX_NOW)]).await, 0);
}

#[tokio::test]
async fn invalid_lock_requests_are_rejected() {
    let td = tempdir().unwrap();
    std::fs::create_dir(td.path().join("d")).unwrap();
    let (_server, mut a, fa, _b, _fb) = two_opens(td.path()).await;

    assert_eq!(
        a.lock(fa, &[(0, 10, LOCK_UNLOCK)]).await,
        ntstatus::STATUS_RANGE_NOT_LOCKED
    );
    for flags in [
        0,
        0x08,
        LOCK_SHARED | LOCK_EXCLUSIVE,
        LOCK_UNLOCK | LOCK_SHARED,
    ] {
        assert_eq!(
            a.lock(fa, &[(0, 10, flags)]).await,
            ntstatus::STATUS_INVALID_PARAMETER,
            "flags {flags:#x}"
        );
    }
    assert_eq!(
        a.lock(fa, &[(0, 10, EX_NOW), (20, 10, LOCK_UNLOCK)]).await,
        ntstatus::STATUS_INVALID_PARAMETER
    );
    // Several elements each need FAIL_IMMEDIATELY.
    assert_eq!(
        a.lock(fa, &[(0, 10, LOCK_EXCLUSIVE), (20, 10, LOCK_EXCLUSIVE)])
            .await,
        ntstatus::STATUS_INVALID_PARAMETER
    );
    assert_eq!(a.lock(fa, &[]).await, ntstatus::STATUS_INVALID_PARAMETER);
    assert_eq!(
        a.lock(fa, &[(u64::MAX, 2, EX_NOW)]).await,
        ntstatus::STATUS_INVALID_LOCK_RANGE
    );
    assert_eq!(
        a.lock(FileId::new(0xDEAD, 0xDEAD), &[(0, 1, EX_NOW)]).await,
        ntstatus::STATUS_FILE_CLOSED
    );
    let dir = a.open("d", FILE_GENERIC_READ, SHARE_ALL).await.unwrap();
    assert_eq!(
        a.lock(dir, &[(0, 1, EX_NOW)]).await,
        ntstatus::STATUS_INVALID_PARAMETER
    );
}

#[tokio::test]
async fn locks_past_the_limit_are_refused() {
    let td = tempdir().unwrap();
    std::fs::write(td.path().join("f.txt"), vec![b'x'; 200]).unwrap();
    let server = Server::start(
        smb_server::SmbServer::builder()
            .max_locks_per_open(2)
            .share(smb_server::Share::new("share", local(td.path())).public()),
    )
    .await;
    let mut a = server.client().await;
    let mut b = server.client().await;
    let fa = a.open("f.txt", RW, SHARE_ALL).await.unwrap();
    let fb = b.open("f.txt", RW, SHARE_ALL).await.unwrap();

    assert_eq!(a.lock(fa, &[(0, 10, EX_NOW), (20, 10, EX_NOW)]).await, 0);
    assert_eq!(
        a.lock(fa, &[(40, 10, EX_NOW)]).await,
        ntstatus::STATUS_INSUFFICIENT_RESOURCES
    );
    // A request that crosses the limit takes none of its ranges.
    assert_eq!(a.lock(fa, &[(0, 10, LOCK_UNLOCK)]).await, 0);
    assert_eq!(
        a.lock(fa, &[(40, 10, EX_NOW), (60, 10, EX_NOW)]).await,
        ntstatus::STATUS_INSUFFICIENT_RESOURCES
    );
    assert_eq!(b.lock(fb, &[(40, 10, EX_NOW)]).await, 0);
    assert_eq!(a.lock(fa, &[(80, 10, EX_NOW)]).await, 0);
}

#[tokio::test]
async fn locks_go_away_with_their_open() {
    let td = tempdir().unwrap();
    let (_server, mut a, fa, mut b, fb) = two_opens(td.path()).await;

    assert_eq!(a.lock(fa, &[(0, 10, EX_NOW)]).await, 0);
    assert_eq!(
        b.lock(fb, &[(0, 10, EX_NOW)]).await,
        ntstatus::STATUS_LOCK_NOT_GRANTED
    );
    a.close(fa).await;
    assert_eq!(b.lock(fb, &[(0, 10, EX_NOW)]).await, 0);
}

async fn pending_lock(client: &mut Client, file: FileId, range: (u64, u64, u32)) -> (u64, u64) {
    let mid = client
        .send_no_wait(Command::Lock, &lock_body(file, &[range]))
        .await;
    let frame = client.next_frame().await;
    let (hdr, _) = parse_response_header(&frame);
    assert_eq!(hdr.command, Command::Lock);
    assert_eq!(hdr.message_id, mid);
    assert_eq!(hdr.channel_sequence_status, ntstatus::STATUS_PENDING);
    (mid, hdr.async_id().unwrap())
}

async fn lock_completed(client: &mut Client, (mid, id): (u64, u64), status: u32) {
    let frame = client.recv_frame(mid).await;
    let (hdr, body) = parse_response_header(&frame);
    assert_eq!(hdr.command, Command::Lock);
    assert_eq!(hdr.async_id(), Some(id));
    assert_eq!(hdr.channel_sequence_status, status);
    if status == 0 {
        assert_eq!(LockResponse::parse(body).unwrap(), LockResponse::default());
    }
}

#[tokio::test]
async fn blocking_lock_teardown_cancel_and_same_conn_unlock() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let td = tempdir().unwrap();
        let (server, mut a, fa, mut b, fb) = two_opens(td.path()).await;
        let other = a.open("f.txt", RW, SHARE_ALL).await.unwrap();
        let take = [(0, 10, EX_NOW)];
        let release = [(0, 10, LOCK_UNLOCK)];

        assert_eq!(a.lock(fa, &take).await, 0);
        let waiting = pending_lock(&mut a, other, (0, 10, LOCK_EXCLUSIVE)).await;
        assert_eq!(a.lock(fa, &release).await, 0);
        lock_completed(&mut a, waiting, 0).await;
        assert_eq!(b.lock(fb, &take).await, ntstatus::STATUS_LOCK_NOT_GRANTED);

        let waiting = pending_lock(&mut b, fb, (0, 10, LOCK_SHARED)).await;
        assert_eq!(a.lock(other, &release).await, 0);
        lock_completed(&mut b, waiting, 0).await;
        let waiting = pending_lock(&mut a, fa, (0, 10, LOCK_EXCLUSIVE)).await;
        b.close(fb).await;
        lock_completed(&mut a, waiting, 0).await;

        let waiting = pending_lock(&mut a, other, (0, 10, LOCK_EXCLUSIVE)).await;
        a.cancel(waiting.0, Some(waiting.1)).await;
        lock_completed(&mut a, waiting, ntstatus::STATUS_CANCELLED).await;
        let waiting = pending_lock(&mut a, other, (0, 10, LOCK_SHARED)).await;
        a.close(other).await;
        lock_completed(&mut a, waiting, ntstatus::STATUS_RANGE_NOT_LOCKED).await;

        for logoff in [false, true] {
            let mut c = server.client().await;
            let fc = c.open("f.txt", RW, SHARE_ALL).await.unwrap();
            let waiting = pending_lock(&mut c, fc, (0, 10, LOCK_EXCLUSIVE)).await;
            if logoff {
                assert_eq!(c.logoff().await, 0);
            } else {
                assert_eq!(c.tree_disconnect().await, 0);
            }
            lock_completed(&mut c, waiting, ntstatus::STATUS_RANGE_NOT_LOCKED).await;
        }

        let fb = b.open("f.txt", RW, SHARE_ALL).await.unwrap();
        assert_eq!(b.lock(fb, &[(20, 10, EX_NOW)]).await, 0);
        let first = pending_lock(&mut b, fb, (0, 10, LOCK_EXCLUSIVE)).await;
        for _ in 1..512 {
            pending_lock(&mut b, fb, (0, 10, LOCK_EXCLUSIVE)).await;
        }
        assert_eq!(
            b.lock(fb, &[(0, 10, LOCK_EXCLUSIVE)]).await,
            ntstatus::STATUS_INSUFFICIENT_RESOURCES
        );
        b.cancel(first.0, None).await;
        lock_completed(&mut b, first, ntstatus::STATUS_CANCELLED).await;
        pending_lock(&mut b, fb, (0, 10, LOCK_EXCLUSIVE)).await;

        // Disconnect must release the other lock even with a full pending queue.
        let waiting = pending_lock(&mut a, fa, (20, 10, LOCK_EXCLUSIVE)).await;
        drop(b);
        lock_completed(&mut a, waiting, 0).await;
        assert_eq!(a.lock(fa, &release).await, 0);
        assert_eq!(a.lock(fa, &take).await, 0);
    })
    .await
    .expect("blocking lock stalled the connection");
}

#[tokio::test]
async fn a_blocking_lock_checks_the_limit_before_and_after_waiting() {
    let td = tempdir().unwrap();
    std::fs::write(td.path().join("f.txt"), b"").unwrap();
    let server = Server::start(
        smb_server::SmbServer::builder()
            .max_locks_per_open(1)
            .share(smb_server::Share::new("share", local(td.path())).public()),
    )
    .await;
    let mut c = server.client().await;
    let holder = c.open("f.txt", RW, SHARE_ALL).await.unwrap();
    let waiter = c.open("f.txt", RW, SHARE_ALL).await.unwrap();
    assert_eq!(c.lock(holder, &[(0, 10, EX_NOW)]).await, 0);
    let lock = (0, 10, LOCK_EXCLUSIVE);
    let waiting = pending_lock(&mut c, waiter, lock).await;
    assert_eq!(c.lock(waiter, &[(10, 10, EX_NOW)]).await, 0);
    let mid = c
        .send_no_wait(Command::Lock, &lock_body(waiter, &[lock]))
        .await;
    let frame = c.next_frame().await;
    let (hdr, _) = parse_response_header(&frame);
    assert_eq!(hdr.message_id, mid);
    assert_eq!(
        hdr.channel_sequence_status,
        ntstatus::STATUS_INSUFFICIENT_RESOURCES
    );
    c.close(holder).await;
    lock_completed(&mut c, waiting, ntstatus::STATUS_INSUFFICIENT_RESOURCES).await;
}

#[tokio::test]
async fn a_lock_can_wait_only_at_the_end_of_a_compound() {
    let td = tempdir().unwrap();
    let (_server, mut a, fa, mut b, fb) = two_opens(td.path()).await;
    assert_eq!(a.lock(fa, &[(0, 10, EX_NOW)]).await, 0);
    let lock = (Command::Lock, lock_body(fb, &[(0, 10, LOCK_SHARED)]), false);
    let echo = (Command::Echo, vec![4, 0, 0, 0], false);
    b.send_compound_no_wait(&[lock.clone(), echo.clone()]).await;
    let replies = split_compound(&b.next_frame().await);
    assert_eq!(replies.len(), 2);
    assert_eq!(
        replies[0].0.channel_sequence_status,
        ntstatus::STATUS_INTERNAL_ERROR
    );
    assert_eq!(replies[1].0.channel_sequence_status, 0);

    let first = b.send_compound_no_wait(&[echo, lock]).await;
    let replies = split_compound(&b.next_frame().await);
    assert_eq!(replies.len(), 2);
    let pending = &replies[1].0;
    assert_eq!(pending.message_id, first + 1);
    assert_eq!(pending.channel_sequence_status, ntstatus::STATUS_PENDING);
    a.close(fa).await;
    lock_completed(&mut b, (first + 1, pending.async_id().unwrap()), 0).await;
}

#[tokio::test]
async fn aborting_serve_releases_a_pending_lock_and_both_opens() {
    let td = tempdir().unwrap();
    std::fs::write(td.path().join("f.txt"), b"").unwrap();
    let (backend, counters) = Probe::new(td.path(), Counters::default());
    let server = Server::public(backend).await;
    let mut client = server.client().await;
    let holder = client.open("f.txt", RW, SHARE_ALL).await.unwrap();
    let waiter = client.open("f.txt", RW, SHARE_ALL).await.unwrap();
    assert_eq!(client.lock(holder, &[(0, 10, EX_NOW)]).await, 0);
    pending_lock(&mut client, waiter, (0, 10, LOCK_EXCLUSIVE)).await;
    assert_eq!(Counters::get(&counters.opens), 2);
    drop(server);
    let eof = tokio::time::timeout(Duration::from_secs(2), client.s.peek(&mut [0]))
        .await
        .expect("socket stayed open after serve was aborted");
    assert_eq!(eof.unwrap(), 0);
    assert!(eventually(|| Counters::get(&counters.closes) == 2).await);
}

#[tokio::test]
async fn only_one_exclusive_lock_waiter_wins_each_release() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let td = tempdir().unwrap();
        let (server, mut a, fa, mut b, fb) = two_opens(td.path()).await;
        let mut c = server.client().await;
        let fc = c.open("f.txt", RW, SHARE_ALL).await.unwrap();
        assert_eq!(a.lock(fa, &[(0, 10, EX_NOW)]).await, 0);
        let wb = pending_lock(&mut b, fb, (0, 10, LOCK_EXCLUSIVE)).await;
        let wc = pending_lock(&mut c, fc, (0, 10, LOCK_EXCLUSIVE)).await;
        let release = [(0, 10, LOCK_UNLOCK)];
        assert_eq!(a.lock(fa, &release).await, 0);
        let (mut left, mut right) = ([0], [0]);
        let (winner, file, won, other, waiting) = tokio::select! {
            result = b.s.peek(&mut left) => {
                assert_eq!(result.unwrap(), 1);
                (&mut b, fb, wb, &mut c, wc)
            }
            result = c.s.peek(&mut right) => {
                assert_eq!(result.unwrap(), 1);
                (&mut c, fc, wc, &mut b, wb)
            }
        };
        lock_completed(winner, won, 0).await;
        assert_eq!(other.send(Command::Echo, &[4, 0, 0, 0]).await.0, 0);
        assert!(other.frames.is_empty(), "both waiters completed");
        assert_eq!(winner.lock(file, &release).await, 0);
        lock_completed(other, waiting, 0).await;
    })
    .await
    .expect("exclusive lock waiter stalled");
}

#[tokio::test]
async fn close_precedes_the_blocking_lock_woken_during_backend_close() {
    use smb_server::wire::messages::CloseRequest;

    tokio::time::timeout(Duration::from_secs(5), async {
        let td = tempdir().unwrap();
        std::fs::write(td.path().join("f"), b"data").unwrap();
        let (backend, counters) = Probe::new(
            td.path(),
            Counters {
                close_gate: Some(tokio::sync::Semaphore::new(0)),
                ..Counters::default()
            },
        );
        let server = Server::public(backend).await;
        let mut a = server.client().await;
        let mut b = server.client().await;
        let held = a.open("f", RW, SHARE_ALL).await.unwrap();
        let waiter = b.open("f", RW, SHARE_ALL).await.unwrap();
        assert_eq!(a.lock(held, &[(0, 1, EX_NOW)]).await, 0);
        let (lock, id) = pending_lock(&mut b, waiter, (0, 1, LOCK_EXCLUSIVE)).await;
        let mut body = Vec::new();
        CloseRequest {
            structure_size: 24,
            flags: 0,
            reserved: 0,
            file_id: waiter,
        }
        .write_to(&mut body)
        .unwrap();
        let close = b.send_no_wait(Command::Close, &body).await;
        assert!(eventually(|| Counters::get(&counters.closes) == 1).await);
        assert_eq!(a.lock(held, &[(0, 1, LOCK_UNLOCK)]).await, 0);
        // Leave the response on the socket until both requests can finish.
        let mut byte = [0];
        let _ = tokio::time::timeout(Duration::from_millis(100), b.s.peek(&mut byte)).await;
        counters.close_gate.as_ref().unwrap().add_permits(2);
        let first = common::read_frame(&mut b.s).await;
        let second = common::read_frame(&mut b.s).await;
        let (first, _) = parse_response_header(&first);
        let (second, _) = parse_response_header(&second);
        assert_eq!((first.command, first.message_id), (Command::Close, close));
        assert_eq!(first.channel_sequence_status, 0);
        assert_eq!((second.command, second.message_id), (Command::Lock, lock));
        assert_eq!(second.async_id(), Some(id));
        assert_eq!(
            second.channel_sequence_status,
            ntstatus::STATUS_RANGE_NOT_LOCKED
        );
        a.close(held).await;
    })
    .await
    .expect("CLOSE and LOCK must both finish");
}
