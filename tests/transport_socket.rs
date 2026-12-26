//! Socket options on accepted connections.

mod common;

use std::time::{Duration, Instant};

use common::start_server;
use common::transport::{ECHO_BODY, connect_in_session_setup, echo, read_response, write_chunks};
use smb_server::SmbServer;
use smb_server::wire::header::Command;
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn pipelined_responses_are_not_delayed() {
    let (addr, handle) = start_server(SmbServer::builder()).await;
    let mut s = connect_in_session_setup(addr).await;

    const ROUNDS: u64 = 10;
    let begin = Instant::now();
    for round in 0..ROUNDS {
        let mut both = echo(2 + 2 * round);
        both.extend_from_slice(&echo(3 + 2 * round));
        s.write_all(&both).await.expect("write");
        for _ in 0..2 {
            let (hdr, _) = read_response(&mut s).await;
            assert_eq!(hdr.command, Command::Echo);
        }
    }
    let elapsed = begin.elapsed();
    assert!(
        elapsed < Duration::from_millis(20 * ROUNDS),
        "{ROUNDS} rounds of two pipelined ECHOs took {elapsed:?}"
    );
    handle.abort();
}

#[tokio::test]
async fn split_and_coalesced_frames_each_get_a_response() {
    let (addr, handle) = start_server(SmbServer::builder()).await;
    let mut s = connect_in_session_setup(addr).await;
    write_chunks(&mut s, &echo(2), &[1]).await;
    let pair = [echo(3), echo(4)].concat();
    write_chunks(&mut s, &pair, &[2, 19, 53, 1]).await;

    let mut ids = Vec::new();
    for _ in 0..3 {
        let (hdr, bytes) = read_response(&mut s).await;
        assert_eq!(hdr.command, Command::Echo);
        assert_eq!(hdr.channel_sequence_status, 0);
        assert_eq!(&bytes[64..], ECHO_BODY);
        ids.push(hdr.message_id);
    }
    ids.sort_unstable();
    assert_eq!(ids, [2, 3, 4]);
    handle.abort();
}
